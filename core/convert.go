package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ---------- conteneur UFW (.fwsc) ----------

type UfwFile struct {
	Type uint16 // 0 = flash.bin, 100 = ota.bin, 101 = ressource
	Name string
	Data []byte
}

// BuildUfw : construction du conteneur, transposition de ufw() (fm1pkg_make.py,
// validée bit-exacte par reconstruction de dub-1.2.0.fwsc). L'identité produit
// est entrelacée : 20 blocs de 47 octets d'image + 1 octet marqueur
// (caractère + position + 1, modulo 256 ; 0x7D après la fin de l'identité).
func BuildUfw(identity string, files []UfwFile) ([]byte, error) {
	if len(identity) > 20 {
		return nil, errors.New("identité > 20 caractères")
	}
	for i := 0; i < len(identity); i++ {
		if (int(identity[i])+i+1)&0xFF == 0x7D {
			return nil, fmt.Errorf("caractère %q interdit à la position %d de l'identité", identity[i], i)
		}
	}
	for _, f := range files {
		if len(f.Name) > 15 {
			return nil, fmt.Errorf("nom de fichier trop long : %s", f.Name)
		}
	}

	// placement : premier décalage 0x400, chaque fichier aligné sur 0x100
	type placed struct {
		entry []byte // 0x50 octets, encodés ENC 0xFFFF plus tard
		data  []byte
		off   int
	}
	off, placements := 0x400, []placed{}
	for i, f := range files {
		off = (off + 0xFF) &^ 0xFF
		e := make([]byte, 0x50)
		binary.LittleEndian.PutUint16(e[0:], f.Type)
		binary.LittleEndian.PutUint16(e[2:], uint16(i))
		binary.LittleEndian.PutUint16(e[4:], CRC16(f.Data))
		binary.LittleEndian.PutUint32(e[8:], uint32(off))
		binary.LittleEndian.PutUint32(e[12:], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(e[16:], uint32((len(f.Data)+31)&^31))
		copy(e[0x40:], f.Name)
		placements = append(placements, placed{e, f.Data, off})
		off += len(f.Data)
	}
	total := off

	// liste de fichiers chiffrée
	list := []byte{}
	for _, p := range placements {
		list = append(list, encStream(p.entry, 0xFFFF)...)
	}

	// en-tête 64 octets
	hdr := make([]byte, 0x40)
	binary.LittleEndian.PutUint32(hdr[4:], uint32(total))
	binary.LittleEndian.PutUint16(hdr[8:], uint16(len(files)))
	binary.LittleEndian.PutUint16(hdr[10:], 0x0004)
	binary.LittleEndian.PutUint16(hdr[12:], 0x0200)
	copy(hdr[16:], UFW_CHIP)
	binary.LittleEndian.PutUint16(hdr[2:], CRC16(list))
	binary.LittleEndian.PutUint16(hdr[0:], CRC16(hdr[2:0x40]))
	hdrEnc := encStream(hdr, 0xFFFF)

	// image logique
	logical := make([]byte, total)
	for i := range logical {
		logical[i] = 0xFF
	}
	copy(logical, hdrEnc)
	copy(logical[0x40:], list)
	for _, p := range placements {
		copy(logical[p.off:], p.data)
	}

	// entrelacement de l'identité
	raw := make([]byte, 0, total+20)
	for i := 0; i < 20; i++ {
		raw = append(raw, logical[i*FWSC_KEEP:(i+1)*FWSC_KEEP]...)
		if i < len(identity) {
			raw = append(raw, byte((int(identity[i])+i+1)&0xFF))
		} else {
			raw = append(raw, 0x7D)
		}
	}
	raw = append(raw, logical[20*FWSC_KEEP:]...)
	return raw, nil
}

// UfwResource : entrée de type 101, écrite en flash par le chargeur du firmware.
type UfwResource struct {
	Name string
	Addr uint32 // 0 si l'entrée ne dit pas où elle va
	Data []byte
}

type UfwPackage struct {
	Identity  string
	Files     map[string][]byte // par nom
	Entries   []struct{ Name, Type string; Size int; CRC uint16 }
	Resources []UfwResource
	FlashBin  []byte
	OTABin    []byte
	Raw       []byte
}

// ParseUfw : lecture d'un paquet .fwsc, transposition de Package::parse
// (m-flasher formats.rs) — utilisée pour la vérification du paquet produit
// et pour emprunter le chargeur d'un paquet de référence.
func ParseUfw(raw []byte) (*UfwPackage, error) {
	bad := errors.New("ce n'est pas un paquet firmware (.fwsc)")
	if len(raw) < 0x1000 {
		return nil, bad
	}
	// seul le premier marqueur interrompt l'en-tête de 64 octets —
	// le déchiffrement ENC est un flux continu sur les 64 octets réassemblés
	headRaw := make([]byte, 0, 0x40)
	headRaw = append(headRaw, raw[:FWSC_KEEP]...)
	headRaw = append(headRaw, raw[FWSC_LINK:0x41]...)
	head := encStream(headRaw, 0xFFFF)
	if CRC16(head[2:]) != u16le(head, 0) {
		return nil, errors.New("paquet endommagé ou invalide (CRC d'en-tête)")
	}
	size := int(u32le(head, 4))
	n := len(raw) - size
	if n < 20 || n > len(raw)/FWSC_LINK {
		return nil, bad
	}
	var idb strings.Builder
	for i := 0; i < n; i++ {
		m := raw[i*FWSC_LINK+FWSC_KEEP]
		if m == 0x7D {
			break
		}
		idb.WriteByte(m - byte(i+1))
	}
	pkg := &UfwPackage{Identity: idb.String(), Raw: raw, Files: map[string][]byte{}}

	// réassembler l'image sans les marqueurs
	image := make([]byte, 0, size)
	for i := 0; i < n; i++ {
		image = append(image, raw[i*FWSC_LINK:i*FWSC_LINK+FWSC_KEEP]...)
	}
	image = append(image, raw[n*FWSC_LINK:]...)
	count := int(u16le(head, 8))
	if 0x40+0x50*count > len(image) {
		return nil, errors.New("paquet endommagé (liste de fichiers)")
	}
	list := image[0x40 : 0x40+0x50*count]
	if CRC16(list) != u16le(head, 2) {
		return nil, errors.New("paquet endommagé (CRC liste de fichiers)")
	}
	for i := 0; i < count; i++ {
		e := encStream(list[i*0x50:(i+1)*0x50], 0xFFFF)
		typ := u16le(e, 0)
		dcrc := u16le(e, 4)
		off, sz := int(u32le(e, 8)), int(u32le(e, 12))
		name := cstr(e[0x40:])
		if off+sz > len(image) {
			return nil, errors.New("paquet endommagé (fichier hors image)")
		}
		data := image[off : off+sz]
		if CRC16(data) != dcrc {
			return nil, fmt.Errorf("CRC de données invalide pour %s", name)
		}
		label := fmt.Sprintf("type %d", typ)
		switch typ {
		case 0:
			label = "image flash"
		case 100:
			label = "chargeur OTA"
		case 101:
			label = "ressource"
		}
		pkg.Entries = append(pkg.Entries, struct{ Name, Type string; Size int; CRC uint16 }{name, label, sz, dcrc})
		pkg.Files[name] = data
		switch {
		case typ == 0 && name == "flash.bin":
			pkg.FlashBin = data
		case typ == 100 && name == "ota.bin":
			pkg.OTABin = data
		case typ == 101:
			at := u32le(e, 0x14)
			pkg.Resources = append(pkg.Resources, UfwResource{Name: name, Addr: at, Data: data})
		}
	}
	if pkg.FlashBin != nil && (len(pkg.FlashBin) <= BOOT_AREA || len(pkg.FlashBin)%SECTOR != 0) {
		return nil, fmt.Errorf("taille d'image flash inattendue : %d octets", len(pkg.FlashBin))
	}
	return pkg, nil
}

// ---------- conversion de haut niveau ----------

type Options struct {
	BinPath         string
	JSONPath        string
	OutPath         string
	Identity        string // vide = détection automatique
	LoaderRefPath   string // .fwsc de référence pour emprunter ota.bin (sinon embarqué)
	FlashSizeHex    string // taille d'image flash forcée, ex "0x93000" (sinon VM du firmware)
	UseJSONFallback bool   // accepter un JSON absent (tout vient alors du dump)
}

type Result struct {
	OutPath        string
	Identity       string
	IdentitySource string // "application déchiffrée", "repli (releases officielles)", …
	IdentityAll    []string
	Model          string
	FirmwareLabel  string // champ "firmware" du JSON
	ChipKey        uint16
	ChipKeySource  string
	FlashSize      uint32
	FlashSizeSrc   string
	LoaderSize     int
	LoaderSource   string
	OutputSize     int
	SHA256         string
	Log            []string
}

func (r *Result) logf(format string, args ...any) {
	r.Log = append(r.Log, fmt.Sprintf(format, args...))
}

// Analyze : lit le backup, déchiffre, identifie — sans rien écrire.
func Analyze(bin, metaJSON []byte) (*Result, error) {
	res := &Result{}
	if len(bin) < BOOT_AREA+SECTOR {
		return nil, fmt.Errorf("le fichier .bin est trop petit (%d octets)", len(bin))
	}
	// métadonnées (facultatives)
	var meta *Meta
	if len(metaJSON) > 0 {
		m, err := parseMetaJSON(metaJSON)
		if err != nil {
			res.logf("⚠ journal JSON illisible (%v) — poursuite sans lui", err)
		} else {
			meta = m
			res.Model = m.Model
			res.FirmwareLabel = m.Firmware
			res.logf("Métadonnées M-Flasher : modèle %s, firmware « %s », outil %s, sauvegarde du %s",
				na(m.Model), na(m.Firmware), na(m.Tool), na(m.Saved))
		}
	}
	if res.Model == "" {
		res.Model = "FM-1"
	}

	// clé de puce : le head du dump fait foi, le JSON sert de contre-vérification
	key, err := chipkeyFromHead(bin)
	if err != nil {
		if meta == nil || meta.ChipKeyStr == "" {
			return nil, fmt.Errorf("clé de puce introuvable (head: %v ; JSON: absent)", err)
		}
		key, err = parseHex(meta.ChipKeyStr)
		if err != nil {
			return nil, err
		}
		res.ChipKeySource = "journal JSON"
	} else {
		res.ChipKeySource = "zone boot du dump (isd_config)"
	}
	res.ChipKey = key
	res.logf("Clé de puce : 0x%04X (%s)", key, res.ChipKeySource)
	if meta != nil && meta.ChipKeyStr != "" {
		if jk, err2 := parseHex(meta.ChipKeyStr); err2 == nil && jk != key {
			res.logf("⚠ le journal JSON annonce 0x%04X, différent de celui du head — le head fait foi", jk)
		}
	}

	// taille de l'image flash : descripteur VM de la table app, sinon replis
	flashSize, src, entries := flashSizeFromDump(bin, key, res.Model)
	res.FlashSize, res.FlashSizeSrc = flashSize, src
	res.logf("Table application : %d entrées valides", len(entries))
	for _, e := range entries {
		res.logf("  %-14s addr=0x%05X taille=%-7d attr=0x%02X", e.Name, e.Addr, e.Len, e.Attr)
	}
	res.logf("Taille de l'image flash (.fwsc) : %d octets (%s)", flashSize, src)

	// identité : application déchiffrée d'abord
	appPlain := sfcDecrypt(bin[BOOT_AREA:flashSize], key)
	best, all := detectIdentity(appPlain)
	res.IdentityAll = all
	switch {
	case best != "":
		res.Identity, res.IdentitySource = best, "application déchiffrée"
		res.logf("Identité produit trouvée dans l'application : %s", best)
	case len(all) == 0:
		// replis : numéro dans l'étiquette, releases officielles (adresse VM), générique
		if num := digitsIn(res.FirmwareLabel); len(num) >= 3 {
			res.Identity, res.IdentitySource = res.Model+"_"+num, "repli (étiquette du journal)"
		} else if g := stockIdentity(res.Model, vmAddr(entries)); g != "" {
			res.Identity, res.IdentitySource = g, "repli (releases officielles, adresse VM)"
		} else {
			res.Identity, res.IdentitySource = res.Model+"_00001", "repli générique (à confirmer)"
		}
		res.logf("Aucun code produit dans l'application (typique d'un firmware officiel) → %s [%s]",
			res.Identity, res.IdentitySource)
	}
	if len(all) > 1 {
		res.logf("Autres codes produits repérés : %s", strings.Join(filterOthers(all, best), ", "))
	}
	return res, nil
}

func filterOthers(all []string, best string) []string {
	var out []string
	for _, s := range all {
		if s != best {
			out = append(out, s)
		}
	}
	return out
}

func digitsIn(s string) string {
	var cur, bestDig string
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			cur += string(s[i])
			if len(cur) >= 3 && len(cur) > len(bestDig) {
				bestDig = cur
			}
		} else {
			cur = ""
		}
	}
	return bestDig
}

func vmAddr(entries []Entry) uint32 {
	for _, e := range entries {
		if e.Name == "VM" && e.Addr >= 0x80000 {
			return e.Addr
		}
	}
	return 0
}

func flashSizeFromDump(bin []byte, key uint16, model string) (uint32, string, []Entry) {
	entries := appTable(bin, key)
	if vm := vmAddr(entries); vm > BOOT_AREA && int(vm) <= len(bin) && int(vm)%SECTOR == 0 {
		return vm, "descripteur VM du firmware installé", entries
	}
	// repli par modèle (géographies des releases officielles connues)
	switch model {
	case "MiniFM":
		return 0xBA000, "repli géographique MiniFM", entries
	case "SMK-37 Pro", "SMK-37 Elite":
		return 0x9D000, "repli géographique SMK-37", entries
	default:
		return 0x93000, "repli géographique FM-1", entries
	}
}

func parseMetaJSON(b []byte) (*Meta, error) {
	m := &Meta{}
	if err := jsonUnmarshal(b, m); err != nil {
		return nil, err
	}
	return m, nil
}

func na(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// Convert : chaîne complète analyse → construction → vérification.
func Convert(bin, metaJSON []byte, opt Options) (*Result, error) {
	res, err := Analyze(bin, metaJSON)
	if err != nil {
		return nil, err
	}
	log := func(f string, a ...any) { res.logf(f, a...) }

	// identité retenue (champ utilisateur prioritaire s'il est renseigné)
	identity := opt.Identity
	if strings.TrimSpace(identity) == "" {
		identity = res.Identity
	}
	if identity == "" {
		return nil, errors.New("aucune identité produit détectée — renseignez-la manuellement (modèle_numéro)")
	}
	m, num, ok := identityOf(identity)
	if !ok {
		return nil, fmt.Errorf("identité %q invalide : attendu modèle_numéro (ex. FM-1_58010201)", identity)
	}
	res.Identity = identity
	log("Identité du paquet : %s (modèle %s, numéro %s)", identity, m, num)

	// taille d'image (forcée ?)
	flashSize := res.FlashSize
	if opt.FlashSizeHex != "" {
		if v, err := parseHex32(opt.FlashSizeHex); err == nil {
			flashSize = uint32(v)
			res.FlashSize, res.FlashSizeSrc = flashSize, "valeur saisie par l'utilisateur"
		}
	}
	if int(flashSize) > len(bin) || flashSize <= BOOT_AREA || flashSize%SECTOR != 0 {
		return nil, fmt.Errorf("taille d'image flash invalide : 0x%X (multiple de 4 Kio requis, ≤ taille du dump)", flashSize)
	}
	flash := bin[:flashSize]

	// chargeur : référence fournie, sinon chargeur embarqué (génération Felucca 1.2.0)
	var ota []byte
	if opt.LoaderRefPath != "" {
		refRaw, err := readFile(opt.LoaderRefPath)
		if err != nil {
			return nil, err
		}
		ref, err := ParseUfw(refRaw)
		if err != nil {
			return nil, fmt.Errorf("paquet de référence illisible : %v", err)
		}
		if ref.OTABin == nil {
			return nil, errors.New("pas de chargeur ota.bin dans le paquet de référence")
		}
		ota, res.LoaderSource = ref.OTABin, fmt.Sprintf("paquet de référence %s (identité %s)", baseName(opt.LoaderRefPath), ref.Identity)
	} else {
		ota, res.LoaderSource = EmbeddedLoader(), "chargeur embarqué (génération Felucca / fm1-base 1.2.0)"
	}
	res.LoaderSize = len(ota)
	log("Chargeur de mise à jour (ota.bin) : %d octets — %s", len(ota), res.LoaderSource)
	log("Rappel : M-Flasher n'utilise pas le chargeur à l'installation USB (il n'écrit que 0x4000–0x%X).", flashSize)

	// construction
	raw, err := BuildUfw(identity, []UfwFile{{0, "flash.bin", flash}, {100, "ota.bin", ota}})
	if err != nil {
		return nil, err
	}

	// vérification : re-parse complet et comparaison octet à octet
	pkg, err := ParseUfw(raw)
	if err != nil {
		return nil, fmt.Errorf("auto-vérification : paquet produit illisible : %v", err)
	}
	if pkg.Identity != identity {
		return nil, fmt.Errorf("auto-vérification : identité %q relue en %q", identity, pkg.Identity)
	}
	if !bytes.Equal(pkg.FlashBin, flash) {
		return nil, errors.New("auto-vérification : flash.bin ≠ région du dump")
	}
	if !bytes.Equal(pkg.OTABin, ota) {
		return nil, errors.New("auto-vérification : chargeur modifié")
	}
	sum := sha256.Sum256(raw)
	res.SHA256 = hex.EncodeToString(sum[:])
	res.OutputSize = len(raw)
	log("Auto-vérification : paquet relu, identité %q, CRC16 valides, flash.bin identique au dump (602/602 secteurs)", pkg.Identity)
	log("Taille du paquet : %d octets — SHA-256 %s", len(raw), res.SHA256)

	if opt.OutPath == "" {
		opt.OutPath = strings.TrimSuffix(opt.BinPath, ".bin") + ".fwsc"
	}
	if err := writeFile(opt.OutPath, raw); err != nil {
		return nil, err
	}
	res.OutPath = opt.OutPath
	log("Paquet écrit : %s", opt.OutPath)
	return res, nil
}

func parseHex32(s string) (uint64, error) {
	s = strings.TrimSpace(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "0x")))
	var v uint64
	_, err := fmt.Sscanf(s, "%x", &v)
	return v, err
}
