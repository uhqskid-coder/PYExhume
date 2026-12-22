<div align="center">

```
 ____  _  _  ____  _  _  _   _  _  _  __  __  ____
(  _ \( \/ )( ___)( \/ )( )_( )( )( )(  \/  )( ___)
 )___/ \  /  )__)  )  (  ) _ (  )(__)(  )    (  )__)
(__)   (__) (____)(_/\_)(_) (_)(______)(_/\/\_)(____)
```

# PYEXHUME

**Déterre le code Python caché dans un `.exe`.**
Extraction, décompilation, pelage d'obfuscation, IOC et rapport — en un seul fichier, sans dépendance, **100 % statique**.

![Python](https://img.shields.io/badge/python-3.8%2B-blue?logo=python&logoColor=white)
![Dépendances](https://img.shields.io/badge/d%C3%A9pendances-0-brightgreen)
![Analyse](https://img.shields.io/badge/analyse-100%25%20statique-critical)
![Plateformes](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Licence](https://img.shields.io/badge/licence-MIT-green)

</div>

---

## Sommaire

- [Pourquoi PYEXHUME ?](#pourquoi-pyexhume-)
- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Exemple de sortie](#exemple-de-sortie)
- [Arborescence des résultats](#arborescence-des-résultats)
- [Comment ça marche](#comment-ça-marche)
- [Formats et versions supportés](#formats-et-versions-supportés)
- [Sécurité de l'outil](#sécurité-de-loutil)
- [Limites connues](#limites-connues)
- [Feuille de route](#feuille-de-route)
- [Usage responsable](#usage-responsable)
- [Contribuer](#contribuer)
- [Licence](#licence)

---

## Pourquoi PYEXHUME ?

Un programme Python compilé avec PyInstaller, cx_Freeze ou py2exe n'est pas vraiment « compilé » : son bytecode est simplement empaqueté dans l'exécutable. Le récupérer est faisable, mais le workflow classique est pénible :

1. trouver et parser l'archive embarquée,
2. réparer les en-têtes `.pyc` (qui sont retirés à l'empaquetage),
3. deviner la version de Python,
4. choisir le bon décompilateur pour cette version,
5. fouiller à la main les chaînes, les couches `base64`/`zlib`/`marshal`, les URL…

**PYEXHUME enchaîne tout ça en une commande** et produit un rapport lisible.

```bash
python pyexhume.py echantillon.exe -o resultats
```

---

## Fonctionnalités

| | |
|---|---|
| 🔎 **Identification du packer** | PyInstaller, cx_Freeze, py2exe, Nuitka, PyArmor, PyOxidizer |
| 📦 **Extraction PyInstaller complète** | CArchive + PYZ, cookies 2.0 et 2.1+, onefile Windows (PE) et Linux (ELF) |
| 🧩 **Reconstruction des `.pyc`** | En-têtes recalculés selon la version de Python (2.7, 3.3 → 3.14) |
| 🧠 **Décompilation automatique** | `pycdc`, `decompyle3`, `uncompyle6` choisis selon la version du bytecode |
| 🦴 **Squelettes de repli** | Quand aucun décompilateur ne sait traiter un module : classes, signatures, noms utilisés et constantes, via un lecteur `marshal` maison |
| 🧅 **Pelage des couches** | `base64`, `hex`, `zlib`, `gzip`, `bz2`, `lzma`, puis charges `marshal`, PE, ELF, zip, source Python — **sans jamais exécuter quoi que ce soit** |
| 🎯 **Extraction d'IOC** | URL, IPv4, e-mails, webhooks Discord, tokens Telegram, clés de registre, `.onion`, chemins Windows, commandes PowerShell |
| 📊 **Score de comportements** | 15 familles de règles (persistance, exfiltration, vol d'identifiants, injection, anti-analyse, rançongiciel…) |
| 🧾 **Rapport HTML + JSON** | Autonome, thème clair/sombre automatique, exploitable par script |
| 🛡️ **Pensé pour des échantillons hostiles** | Pas d'`exec`, lecteur `marshal` sûr, protection anti path-traversal |

---

## Installation

Aucune dépendance Python : un fichier, c'est tout.

```bash
git clone https://github.com/uhqskid-coder/pyexhume.git
cd pyexhume
python pyexhume.py --help
```

### Décompilateurs (recommandé)

Sans eux, tu obtiens quand même l'extraction, les squelettes, le pelage, les IOC et le rapport. Pour récupérer du **vrai code source** :

```bash
python pyexhume.py --setup
```

Cette commande :

- installe `xdis`, `uncompyle6` et `decompyle3` via pip (Python ≤ 3.8) ;
- clone et compile **[pycdc](https://github.com/zrax/pycdc)** dans `~/.pyexhume/bin` (indispensable pour Python ≥ 3.9) — nécessite `git`, `cmake` et `g++`/`make`.

> **Windows** : la compilation automatique de pycdc n'est pas gérée. Compile-le à la main (Visual Studio + CMake) et mets `pycdc.exe` dans ton `PATH` ou dans `%USERPROFILE%\.pyexhume\bin`, ou travaille sous **WSL**.

PYEXHUME retrouve les outils dans le `PATH`, à côté de l'interpréteur Python, et dans `~/.pyexhume/bin`.

---

## Utilisation

```text
python pyexhume.py CIBLE [-o DOSSIER] [options]
```

| Option | Effet |
|---|---|
| `-o, --output DIR` | Dossier de sortie (défaut : `<nom>_exhume`) |
| `--list` | Liste le contenu de l'archive PyInstaller et quitte |
| `--all` | Analyse et décompile aussi les bibliothèques tierces |
| `--no-decompile` | Extraction + squelettes uniquement (rapide) |
| `--no-peel` | Désactive la recherche de couches encodées |
| `--no-html` | Ne génère pas `report.html` |
| `--setup` | Installe les décompilateurs |
| `-q, --quiet` | Sortie minimale |

### Exemples

```bash
# Analyse complète
python pyexhume.py malware.exe -o sortie

# Voir ce qu'il y a dedans sans rien extraire
python pyexhume.py app.exe --list

# Rapide : pas de décompilation
python pyexhume.py app.exe --no-decompile

# Tout décompiler, bibliothèques tierces incluses
python pyexhume.py app.exe --all

# Un .pyc seul, ou un library.zip (cx_Freeze / py2exe)
python pyexhume.py module.pyc
python pyexhume.py library.zip
```

---

## Exemple de sortie

Test réalisé sur un exécutable PyInstaller (Python 3.12) contenant une charge `base64 → zlib` cachée :

```text
[*] sample_app  7.1 Mo  sha256=36625655737909dd…  entropie=7.99
[+] PyInstaller (cookie 2.1+) — Python 3.12 — 29 entrées
[*] 109 modules Python récupérés — 1 à analyser
[!] 1 charge(s) cachée(s) pelée(s) dans out/peeled
[*] décompilateurs : pycdc
[+] sample_app                       ok       (pycdc)

════════════════════════════════════════════════════════════════
 Packer      : PyInstaller
 Python      : 3.12
 Modules     : 1 entry · 0 local · 0 lib · 103 stdlib · 5 boot
 Score       : 9 — à surveiller  (heuristique, pas un verdict)
   • Décodage / désérialisation (obfuscation) [b64decode, decompress]
   • Réseau [socket]
   • Exfiltration (webhook / bot / mail) [discord.com/api/webhooks, WEBHOOK]
   • Exécution de commandes système [Popen, subprocess]
 IOC url             : 3  http://198.51.100.23/beacon
 IOC ipv4            : 2  198.51.100.23
 IOC webhook_discord : 1  https://discord.com/api/webhooks/123456789012345678/abcDEF_ghi-JKL
════════════════════════════════════════════════════════════════
```

Même sans décompilateur, le squelette reconstruit donne la structure du programme :

```python
class Agent:  # ligne 7
    # noms utilisés : run
    def __init__(self, host, port):  # ligne 9
        ...

    def run(self, cmd, *args, timeout, **kw):  # ligne 11
        # noms utilisés : subprocess, Popen
        ...
```

---

## Arborescence des résultats

```text
resultats/
├── report.html     ← commence par là
├── report.json     ← mêmes données, pour automatiser
├── src/            ← code décompilé (.py) + squelettes (.skeleton.py) + désassemblages (.dis.txt)
├── pyc/            ← .pyc reconstruits, réutilisables avec n'importe quel décompilateur
├── peeled/         ← charges cachées retrouvées (couches décodées)
└── extracted/      ← DLL, .so et fichiers de données embarqués
```

---

## Comment ça marche

```mermaid
flowchart LR
    A[Binaire] --> B[Identification<br/>du packer]
    B --> C{Conteneur}
    C -->|PyInstaller| D[CArchive + PYZ]
    C -->|zip / library.zip| E[Extraction zip]
    C -->|autre| F[Chaînes ASCII brutes]
    D --> G[.pyc reconstruits]
    E --> G
    G --> H[Lecteur marshal<br/>maison]
    H --> I[Pelage des couches]
    I -->|nouveaux .pyc| G
    G --> J[Décompilation<br/>pycdc / decompyle3 / uncompyle6]
    H --> K[Squelettes .py]
    H --> L[IOC + comportements]
    F --> L
    J --> M[Rapport<br/>HTML + JSON]
    K --> M
    L --> M
```

Points techniques notables :

- **Lecteur `marshal` indépendant de la version** : il connaît la disposition des *code objects* de Python 2.7 et 3.3 → 3.14. Il peut donc lire du bytecode d'une autre version que celle de l'interpréteur qui fait tourner l'outil, et il n'appelle jamais `marshal.loads` natif sur des données non fiables.
- **En-têtes `.pyc`** : la magic du PYZ est utilisée en priorité ; à défaut, elle est déduite de la version stockée dans le cookie PyInstaller.
- **Pelage récursif** : une constante `base64 → zlib → marshal` est décodée couche par couche, le résultat est écrit dans `peeled/`, et si c'est du bytecode il repart dans le pipeline de décompilation.
- **Classement des modules** : `entry` (scripts d'entrée), `local` (modules du programme), `lib` (tiers, repéré via les `*.dist-info` et une liste connue), `stdlib`, `boot` (runtime PyInstaller), `peeled` (charges retrouvées). Par défaut seuls `entry`, `local` et `peeled` sont analysés.

---

## Formats et versions supportés

| Conteneur | Statut |
|---|---|
| **PyInstaller** (onefile / ELF / PE, cookie 2.0 et 2.1+) | ✅ Extraction complète — testé sur Python 3.12 |
| **`.pyc` seul** | ✅ |
| **zip / `library.zip`** (cx_Freeze, py2exe) | 🟡 Implémenté, pas encore validé sur des échantillons réels |
| **Nuitka** | 🔎 Détection + analyse des chaînes uniquement (pas de bytecode à récupérer) |
| **PyArmor** | 🔎 Détection uniquement (bytecode chiffré) |
| **PyOxidizer** | 🔎 Détection uniquement |
| PYZ chiffré (`--key`, PyInstaller < 6) | ⚠️ Détecté et signalé, non déchiffré |

| Version du bytecode | Décompilateur utilisé |
|---|---|
| 3.9 → 3.14 | `pycdc` |
| 3.7 → 3.8 | `decompyle3`, puis `uncompyle6`, puis `pycdc` |
| ≤ 3.6 et 2.7 | `uncompyle6`, puis `decompyle3`, puis `pycdc` |

Le lecteur `marshal` et les squelettes couvrent 2.7 et 3.3 → 3.14, mais seul **Python 3.12** a été validé de bout en bout pour l'instant. Les retours sur les autres versions sont les bienvenus.

---

## Sécurité de l'outil

PYEXHUME est fait pour manipuler des échantillons potentiellement malveillants :

- **Aucune exécution** : ni `exec`, ni `eval`, ni import dynamique du code analysé. Les décompilateurs externes ne font que lire du bytecode.
- **`marshal` sûr** : lecteur écrit à la main, avec limites de profondeur et de taille, au lieu de `marshal.loads`.
- **Anti path-traversal** : tous les noms de fichiers provenant de l'échantillon (`../../x`, chemins absolus, lettres de lecteur…) sont neutralisés avant écriture.
- **Bornes** : taille des entrées, nombre de chaînes et longueur des IOC plafonnés.

Cela ne remplace pas une **VM isolée** : tu manipules ensuite des DLL, des charges décodées et des `.pyc` qui, eux, sont dangereux si tu les exécutes.

---

## Limites connues

- Les décompilateurs sont imparfaits, surtout sur les Python récents : la sortie de `pycdc` peut contenir des erreurs (valeurs par défaut des arguments, blocs complexes). Le statut `partiel` et le `.skeleton.py` voisin servent de garde-fou.
- Le **score de comportements** est une heuristique par mots-clés : un logiciel légitime peut en déclencher beaucoup, un malware discret très peu. Ce n'est **pas** un verdict.
- Le pelage ne traite que des encodages « classiques » : pas de chiffrement avec clé, pas de VM d'obfuscation.
- Les modules d'un PYZ chiffré (`--key`) ne sont pas récupérés.

---

## Feuille de route

- [ ] Déchiffrement des PYZ `--key` (PyInstaller < 6, AES-CFB)
- [ ] Validation sur cx_Freeze et py2exe réels
- [ ] Interface graphique (Tkinter ou web local)
- [ ] Analyse en lot d'un dossier d'échantillons + export CSV
- [ ] Règles YARA générées à partir des IOC
- [ ] Support des archives PyInstaller « onedir »
- [ ] Mode comparaison entre deux versions d'un même programme

---

## Usage responsable

PYEXHUME est un outil de **reverse engineering défensif et pédagogique** : analyse de malwares, audit de ses propres binaires, récupération de code perdu, CTF, recherche.

N'analyse que des programmes **qui t'appartiennent ou que tu es légalement autorisé à étudier**. Selon ton pays, le contournement de protections ou la rétro-ingénierie de logiciels sous licence peut être encadré. Les auteurs déclinent toute responsabilité en cas de mauvais usage.

Travaille toujours sur des échantillons suspects dans une **machine virtuelle isolée**, sans réseau si possible.

---

## Contribuer

Les issues et pull requests sont les bienvenues, en particulier :

- des **échantillons de test inoffensifs** (cx_Freeze, py2exe, PyInstaller 4/5, Python 3.8–3.11 et 3.13+),
- des **règles de comportement** supplémentaires,
- des correctifs sur le lecteur `marshal` pour des versions de Python peu testées.

Quand tu signales un bug, indique : le packer, la version de Python (visible dans le rapport) et l'extrait de sortie du terminal.

---

## Licence

[MIT](LICENSE) — fais-en bon usage.
