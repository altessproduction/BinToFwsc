# BinToFwsc

**Convertisseur de sauvegarde M-Flasher → paquet firmware `.fwsc` pour M-VAVE FM-1.**

M-Flasher sait sauvegarder l'intégralité de la mémoire flash d'un FM-1 (fichier
`.bin` + journal `.json`), mais ne sait pas transformer cette sauvegarde en
paquet installable `.fwsc` — le même format que les firmwares officiels M-VAVE
et communautaires (Dub Machine, Felucca, SLOOP…). BinToFwsc comble ce manque :
il reconstruit un paquet **installable** à partir de votre sauvegarde, pour
archivage, partage ou réinstallation propre d'un firmware (ex. restoration via
M-Flasher « Install firmware (.fwsc) »).

Outil personnel, écrit en Go, interface native Windows. Fonctionne hors ligne.

## Téléchargement

`dist/BinToFwsc.exe` (Windows x64, ~5,7 Mo, aucune dépendance).

Empreinte SHA-256 :

```
ba27b73c078befd6e705cf5a782650efcabd9f57d08869b088b01d11854ce7c0
```

L'exécutable n'est pas signé numériquement : Windows Defender SmartScreen peut
afficher « Windows a protégé votre PC ». Cliquez **Informations
complémentaires** → **Exécuter quand même**. L'outil n'accède à aucun réseau et
n'écrit rien en dehors du fichier `.fwsc` de sortie.

## Utilisation (interface graphique)

1. **Fichiers d'entrée** : choisissez le `.bin` de M-Flasher ; le `.json` est
   détecté automatiquement s'il est à côté (facultatif).
2. **Analyser** : l'outil déchiffre l'application et affiche la clé de puce, la
   table application, la taille d'image flash et l'identité produit détectée.
3. Ajustez si besoin l'identité (`modèle_numéro`) et la taille d'image — les
   défauts détectés sont presque toujours corrects.
4. **Convertir en .fwsc** : le paquet est écrit, relu et vérifié (CRC16,
   identité, `flash.bin` identique au dump) ; le journal affiche le SHA-256.

## Mode ligne de commande

```text
BinToFwsc.exe analyse   <fichier.bin> [fichier.json]
BinToFwsc.exe convertir <fichier.bin> [fichier.json] [-o sortie.fwsc]
                        [--identite FM-1_58010201]
                        [--chargeur reference.fwsc]
                        [--taille 0x93000]
BinToFwsc.exe verifier  <fichier.fwsc>
```

## Ce que l'outil fait automatiquement

- **Clé de puce** : lue dans la zone boot du dump (entrée `isd_config.ini`,
  enregistrement de 34 octets) et contre-vérifiée avec le journal `.json` s'il
  est fourni.
- **Taille de l'image flash** : lue dans les descripteurs de régions du
  firmware installé (descripteur `VM` — `0x93000` pour un FM-1).
- **Identité produit** : détection dans les chaînes de l'application
  déchiffrée (chiffrement SFC de JieLi, méthode de M-Flasher). Les firmwares
  officiels M-VAVE n'embarquent pas leur code produit : un repli propose
  `FM-1_014/015/016` d'après l'adresse de la région `VM` — vérifiez la version
  affichée sur l'écran de votre instrument avant de convertir.
- **Chargeur de mise à jour (`ota.bin`)** : embarqué dans l'exécutable
  (génération Felucca / fm1-base 1.2.0), remplaçable par le chargeur d'un
  paquet de référence (`--chargeur`). Rappel : **M-Flasher n'utilise pas le
  chargeur** à l'installation USB — il n'écrit que la zone application
  (`0x04000`–`0x92FFF` sur FM-1) et conserve la zone de démarrage.
- **Auto-vérification** : le paquet produit est relu avec le même parseur que
  M-Flasher ; toute divergence bloque la sortie.

Le format `.fwsc` (conteneur UFW JieLi : en-tête, liste de fichiers chiffrée
ENC, identité entrelacée sur 20 blocs de 47 octets) est reproduit à
l'identique ; la conversion de référence sur un backup réel de FM-1 produit un
paquet **octet pour octet** identique à une reconstruction manuelle validée
contre `dub-1.2.0.fwsc`.

## Limites et avertissements

- Le paquet `.fwsc` ne contient **ni vos presets, ni vos réglages, ni la
  calibration** (zones `VM`/`BTIF`/`USR`, hors paquet). Le fichier `.bin`
  d'origine reste la sauvegarde complète de référence : conservez-le.
- Tester sur M-VAVE FM-1 et Fame MiniFM (géographie mémoire prise en charge en
  repli pour SMK-37 Pro/Elite, non testée sur matériel réel).
- Installer un firmware est à vos risques et périls. En cas de problème :
  m-bootloader (maintenir `REC` à l'allumage) ou M-Flasher permettent de
  récupérer une unité soft-brickée.
- Ne convertissez pas un `.bin` d'un autre modèle avec une identité FM-1 :
  M-Flasher refuserait le paquet.

## Compilation depuis les sources

Go ≥ 1.23 requis. La ressource Windows (`rsrc_windows_amd64.syso`, manifest +
icône) est fournie : un simple `go build` suffit.

```sh
# exécutable Windows (depuis n'importe quel OS)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o dist/BinToFwsc.exe ./cmd/bintofwsc

# régénérer la ressource Windows (si app.manifest ou icon.ico change)
go install github.com/akavel/rsrc@latest
rsrc -arch amd64 -manifest app.manifest -ico icon.ico -o rsrc_windows_amd64.syso

# tests (fournir les fixtures via variables d'environnement)
BACKUP_BIN=… BACKUP_JSON=… REF_FWSC=… DELIVERED_FWSC=… go test ./core/
```

La GUI utilise [lxn/walk](https://github.com/lxn/walk) (widgets Win32 natifs,
sans CGO).

## Sources et crédits

- **Format `.fwsc`/UFW** : `fm1pkg_make.py` du dépôt
  [sloop-fm1](https://github.com/kurogedelic/sloop-fm1) (GPL-3.0) — conteneur
  `ufw()` et parseur transposés en Go.
- **Détections** (tables boot/app, clé de puce, identité) :
  [m-flasher](https://github.com/jvitkauskas/m-flasher) (MIT),
  `src/formats.rs` et `src/firmware.rs`.
- **Chargeur embarqué** : release v1.2.0 de
  [fm1-dub](https://github.com/sbegueria/fm1-dub) (famille Felucca / fm1-base).
- Tests de validité : reconstruction bit-exacte de `dub-1.2.0.fwsc`.

## Licence

`GPL-3.0-only` — voir [LICENSE](LICENSE). Ce projet dérive du code GPL-3.0 de
`sloop-fm1` (`fm1pkg_make.py`) et transpose des portions MIT de `m-flasher`
(attribuées ci-dessus). Fourni tel quel, sans garantie — usage privé.
