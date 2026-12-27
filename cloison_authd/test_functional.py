# SPDX-License-Identifier: BSD-2-Clause
#
# Test fonctionnel de cloison-authd, en root sur un FreeBSD de test (CI, builder),
# jamais sur l'appliance (aucun interpréteur, ADR-0012) :
#   doas python3 -I cloison_authd/test_functional.py <racine du dépôt>
# Après « make » (ci/check.sh). Pile de cloison_authd/cloison-api.pam, puis phrase
# B29 seule, avec ou sans ses espaces (pam_cloison_passphrase), et sans le module.
# Comptes, phrases de passe, graines TOTP et codes de secours de test sont générés
# ici, gardés en mémoire, jamais affichés ; tout est supprimé à la fin.
import base64, hashlib, hmac, os, pwd, re, secrets, socket, struct, subprocess, sys, time

H = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.getcwd()
TOTP = H + '/pam_cloison_totp/cloison-totp'
B29 = 'bcdefghjknprstuvx'
DIR = '/tmp/authd-test'
SOCK = DIR + '/authd.sock'
PAM = '/etc/pam.d/cloison-api-test'
USERS = ['ztauthapi', 'ztalice', 'ztbob']
results = []

def sh(*a, **k):
    return subprocess.run(a, check=True, capture_output=True, text=True, **k)

def totp(secret, t=None, digits=6):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    ctr = int((t or time.time()) // 30)
    d = hmac.new(key, struct.pack('>Q', ctr), hashlib.sha256).digest()
    o = d[-1] & 15
    return str((struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 10 ** digits).zfill(digits)

def enroll(user):
    p = subprocess.Popen([TOTP, 'enroll', user], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    out = ''
    while 'Premier code' not in out:
        ch = p.stdout.read(1)
        if not ch:
            raise SystemExit('enrôlement interrompu : ' + re.sub(r'[A-Z2-7]{16,}', '<masqué>', out)[-300:])
        out += ch
    secret = re.search(r'Secret\s*:\s*([A-Z2-7]+)', out).group(1)
    rest, _ = p.communicate(totp(secret) + '\n', timeout=60)
    codes = re.findall(r'^\s*\d+\.\s+([a-z ]{19})\s*$', rest, re.M)
    if p.returncode != 0 or len(codes) != 10:
        raise SystemExit('enrôlement refusé')
    return secret, codes

def ask(user, pw, code, origin='192.0.2.10', as_uid=None, raw=None):
    """Envoie une requête depuis un processus enfant sous as_uid ; renvoie la réponse."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            if as_uid is not None:
                os.setgid(pwd.getpwuid(as_uid).pw_gid)
                os.setuid(as_uid)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect(SOCK)
            s.sendall(raw if raw is not None else
                      b'\0'.join(x.encode() for x in (user, pw, code, origin)) + b'\0')
            data = b''
            while True:
                c = s.recv(64)
                if not c:
                    break
                data += c
            os.write(w, data or '(fermé sans réponse)'.encode())
        except Exception as e:
            os.write(w, ('(exception ' + type(e).__name__ + ')').encode())
        os._exit(0)
    os.close(w)
    data = b''
    while True:
        c = os.read(r, 256)
        if not c:
            break
        data += c
    os.waitpid(pid, 0)
    return data.decode().strip()

def b29():
    """Phrase B29 de test : les 30 lettres et la forme groupée affichée."""
    flat = ''.join(secrets.choice(B29) for _ in range(30))
    return flat, ' '.join(flat[i:i + 5] for i in range(0, 30, 5))

def stack(*auth):
    open(PAM, 'w').write(''.join('auth %s\n' % a for a in auth) + 'account required pam_unix.so\n')

def check(name, got, want):
    ok = got == want
    results.append(ok)
    print(('OK   ' if ok else 'ÉCHEC') + ' %-48s %s' % (name, got if ok else '%s (attendu %s)' % (got, want)))

def failures(user):
    return sh(TOTP, 'status', user).stdout

d = None
made_db = False
pw = {u: secrets.token_urlsafe(18) for u in USERS}
# ztalice : phrase B29 (6 groupes de 5 lettres), comme les comptes de l'appliance.
pw['ztalice'], alice_grouped = b29()
try:
    os.makedirs(DIR, mode=0o755, exist_ok=True)
    made_db = not os.path.isdir('/var/db/cloison/totp')
    if made_db:
        os.makedirs('/var/db/cloison/totp', mode=0o700)
        os.chmod('/var/db/cloison/totp', 0o700)
    sh('pw', 'groupadd', 'cloison-admin')
    for u in USERS:
        sh('pw', 'useradd', u, '-m', '-s', '/usr/sbin/nologin' if u == 'ztauthapi' else '/bin/sh',
           *(['-G', 'cloison-admin'] if u == 'ztalice' else []))
        subprocess.run(['pw', 'usermod', u, '-h', '0'], input=pw[u] + '\n', text=True, check=True)
    for m in ('pam_cloison_totp', 'pam_cloison_passphrase'):
        sh('install', '-o', 'root', '-g', 'wheel', '-m', '0444',
           '%s/%s/%s.so' % (H, m, m), '%s/%s.so' % (DIR, m))
    # Même pile que cloison_authd/cloison-api.pam.
    stack('optional %s/pam_cloison_passphrase.so' % DIR,
          'required pam_unix.so no_warn use_first_pass',
          'required %s/pam_cloison_totp.so' % DIR)
    a_secret, a_codes = enroll('ztalice')
    b_secret, _ = enroll('ztbob')
    api = pwd.getpwnam('ztauthapi').pw_uid
    d = subprocess.Popen([H + '/cloison_authd/cloison-authd', '-u', 'ztauthapi', '-s', SOCK,
                          '-p', 'cloison-api-test'])
    for _ in range(50):
        if os.path.exists(SOCK):
            break
        time.sleep(0.1)
    st = os.stat(SOCK)
    check('socket 0660, groupe de l\'API', '%o %d' % (st.st_mode & 0o777, st.st_gid),
          '660 %d' % pwd.getpwnam('ztauthapi').pw_gid)

    # Attendre le début d'une période : le code reste valide pendant les essais.
    # Le code de la période d'enrôlement a servi à l'activation (anti-rejeu) :
    # attendre la période suivante, et son début, pour que le code reste valide.
    enrolled = int(time.time() // 30)
    while int(time.time() // 30) <= enrolled or time.time() % 30 > 20:
        time.sleep(1)
    code = totp(a_secret)
    check('membre, phrase et TOTP justes', ask('ztalice', pw['ztalice'], code, as_uid=api), 'ACCEPT totp')
    check('même TOTP rejoué', ask('ztalice', pw['ztalice'], code, as_uid=api), 'REFUSE')
    check('phrase fausse, TOTP suivant', ask('ztalice', 'faux', totp(a_secret, time.time() + 30), as_uid=api), 'REFUSE')
    check('phrase juste, code de secours', ask('ztalice', pw['ztalice'], a_codes[0], as_uid=api), 'ACCEPT recovery 9')
    check('même code de secours réutilisé', ask('ztalice', pw['ztalice'], a_codes[0], as_uid=api), 'REFUSE')
    check('phrase B29 avec espaces, code de secours', ask('ztalice', alice_grouped, a_codes[2], as_uid=api),
          'ACCEPT recovery 8')
    before = failures('ztbob')
    check('hors groupe (identifiants justes)', ask('ztbob', pw['ztbob'], totp(b_secret), as_uid=api), 'REFUSE')
    check('hors groupe : second facteur intact', failures('ztbob') == before, True)
    check('compte inconnu', ask('ztpersonne', 'x', '123456', as_uid=api), 'REFUSE')
    check('requête mal formée', ask('', '', '', as_uid=api, raw=b'ztalice\0sans-fin'), 'ERROR')
    check('appelant autre que l\'API (root)', ask('ztalice', pw['ztalice'], '123456'), '(fermé sans réponse)')
    for _ in range(5):
        ask('ztalice', pw['ztalice'], '000000', as_uid=api)
    check('après 5 codes faux : verrouillé', ask('ztalice', pw['ztalice'], a_codes[1], as_uid=api), 'LOCKED')

    # Phrase seule (pile sans second facteur, relue à chaque pam_start) : le refus ne
    # peut venir que de pam_unix. Le code envoyé n'est demandé par aucun module.
    stack('optional %s/pam_cloison_passphrase.so' % DIR, 'required pam_unix.so no_warn use_first_pass')
    other, other_grouped = b29()
    forms = {
        'avec espaces': (alice_grouped, 'ACCEPT totp'),
        'sans espaces': (pw['ztalice'], 'ACCEPT totp'),
        'fausse, avec espaces': (other_grouped, 'REFUSE'),
        'fausse, sans espaces': (other, 'REFUSE'),
        'double espace': (alice_grouped.replace(' ', '  ', 1), 'REFUSE'),
        'majuscules': (alice_grouped.upper(), 'REFUSE'),
        'espace en fin': (alice_grouped + ' ', 'REFUSE'),
        'groupes de 6 puis 4': (alice_grouped[:5] + alice_grouped[6] + ' ' + alice_grouped[7:], 'REFUSE'),
    }
    for name, (typed, want) in forms.items():
        check('phrase seule, ' + name, ask('ztalice', typed, '000000', as_uid=api), want)
    # Sans le module, la forme groupée est refusée : c'est bien lui qui retire les espaces.
    stack('required pam_unix.so no_warn')
    check('sans le module, avec espaces', ask('ztalice', alice_grouped, '000000', as_uid=api), 'REFUSE')
    check('sans le module, sans espaces', ask('ztalice', pw['ztalice'], '000000', as_uid=api), 'ACCEPT totp')
finally:
    if d:
        d.terminate()
        d.wait()
    for u in USERS:
        subprocess.run(['pw', 'userdel', u, '-r'], capture_output=True)
        for suf in ('', '.state', '.recovery', '.pending'):
            try:
                os.remove('/var/db/cloison/totp/' + u + suf)
            except FileNotFoundError:
                pass
    subprocess.run(['pw', 'groupdel', 'cloison-admin'], capture_output=True)
    for f in (PAM, SOCK, DIR + '/pam_cloison_totp.so', DIR + '/pam_cloison_passphrase.so'):
        try:
            os.remove(f)
        except FileNotFoundError:
            pass
    if made_db:
        subprocess.run(['rm', '-rf', '/var/db/cloison'])
    left = [u for u in USERS if subprocess.run(['id', u], capture_output=True).returncode == 0]
    print('Nettoyage :', 'comptes restants ' + ' '.join(left) if left else 'comptes, graines et pile PAM supprimés')
print('%d/%d contrôles réussis' % (sum(results), len(results)))
sys.exit(0 if results and all(results) else 1)
