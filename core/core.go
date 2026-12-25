// Package core : conversion d'un backup M-Flasher (.bin + .json) en paquet .fwsc
// pour M-VAVE FM-1. Portage Go des implémentations validées :
//   - format UFW/.fwsc : fm1pkg_make.py (sloop-fm1, GPL-3.0) + m-flasher src/formats.rs
//   - détections (table boot, table app, chipkey, identité) : m-flasher src/formats.rs + src/firmware.rs
package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	SECTOR    = 0x1000 // 4 Kio
	BOOT_AREA = 0x4000 // 16 Kio
	BOOT_AT   = 0xA0   // début de uboot.boot dans la zone boot
	FWSC_KEEP = 0x2F   // octets d'image par bloc d'entrelacement
	FWSC_LINK = 0x30   // pas du bloc d'entrelacement (47 + 1 marqueur)
	UFW_CHIP  = "AC791N"
)

// ---------- primitives ----------

var crcTable [256]uint16

func init() {
	for i := 0; i < 256; i++ {
		c := uint16(i << 8)
		for j := 0; j < 8; j++ {
			if c&0x8000 != 0 {
				c = (c << 1) ^ 0x1021
			} else {
				c <<= 1
			}
		}
		crcTable[i] = c
	}
}

// CRC16 : poly 0x1021, init 0 (CRC-16/XMODEM), comme partout dans le format JieLi.
func CRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc = (crc << 8) ^ crcTable[((crc>>8)^uint16(b))&0xFF]
	}
	return crc
}

// encStream : chiffre symétrique JieLi ENC (XOR par flux LFSR, poly 0x1021).
// Le flux repart de `key` à chaque appel ; pour les blocs de 32 octets du SFC,
// la clé est mélangée à l'adresse (voir sfcDecrypt).
func encStream(data []byte, key uint16) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ byte(key)
		key = (key << 1) ^ keyStep(key)
	}
	return out
}

func keyStep(key uint16) uint16 {
	if key&0x8000 != 0 {
		return 0x1021
	}
	return 0
}

// sfcDecrypt déchiffre une région app area (base = 0x4000 en flash, offsets
// relatifs à la région) : ENC par blocs de 32 octets, clé chipkey ^ (a>>2).
func sfcDecrypt(region []byte, key uint16) []byte {
	out := make([]byte, len(region))
	for a := 0; a < len(region); a += 32 {
		end := a + 32
		if end > len(region) {
			end = len(region)
		}
		blk := encStream(region[a:end], key^uint16(a>>2))
		copy(out[a:end], blk)
	}
	return out
}

func u16le(b []byte, at int) uint16 { return binary.LittleEndian.Uint16(b[at:]) }
func u32le(b []byte, at int) uint32 { return binary.LittleEndian.Uint32(b[at:]) }

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// ---------- tables de fichiers (32 octets par entrée) ----------

type Entry struct {
	DataCRC uint16
	Addr    uint32
	Len     uint32
	Attr    byte
	Index   uint16
	Name    string
	Valid   bool
}

func parseEntry(raw []byte) Entry {
	e := Entry{
		DataCRC: u16le(raw, 2),
		Addr:    u32le(raw, 4),
		Len:     u32le(raw, 8),
		Attr:    raw[12],
		Index:   u16le(raw, 14),
		Name:    cstr(raw[16:32]),
		Valid:   CRC16(raw[2:]) == u16le(raw, 0),
	}
	return e
}

// bootTable : table de la zone boot (uboot.boot, isd_config.ini, app_dir_head,
// key_mac) — entrées ENC 0xFFFF par blocs de 32 o, de 0x20 à BOOT_AT.
func bootTable(flash []byte) []Entry {
	if len(flash) < BOOT_AREA {
		return nil
	}
	var out []Entry
	for a := 0x20; a+32 <= BOOT_AT; a += 32 {
		e := parseEntry(encStream(flash[a:a+32], 0xFFFF))
		if !e.Valid {
			break
		}
		out = append(out, e)
	}
	return out
}

// appTable : table de la zone app (app_area_head, app.bin, cfg_tool.bin et les
// descripteurs de régions VM/PRCT/BTIF/USR) — entrées SFC à BOOT_AREA+32*i.
func appTable(flash []byte, key uint16) []Entry {
	var out []Entry
	for i := 0; i < 16; i++ {
		a := 32 * i
		start := BOOT_AREA + a
		if start+32 > len(flash) {
			break
		}
		e := parseEntry(encStream(flash[start:start+32], key^uint16(a>>2)))
		if !e.Valid {
			break
		}
		out = append(out, e)
	}
	return out
}

// chipkeyDecode : clé de puce depuis le blob de 32 octets de l'isd_config.
func chipkeyDecode(blob []byte) uint16 {
	if len(blob) < 32 {
		return 0
	}
	s := 0
	for _, b := range blob[:16] {
		s += int(b)
	}
	threshold := s & 0xFF
	if threshold >= 0xE0 {
		threshold = 0xAA
	} else if threshold <= 0x10 {
		threshold = 0x55
	}
	var key uint16
	for i := 0; i < 16; i++ {
		if blob[16+i]^blob[15-i] < byte(threshold) {
			key |= 1 << uint(i)
		}
	}
	return key
}

// chipkeyFromHead : la clé de puce réelle de l'unité, lue dans le head du dump
// (entrée isd_config.ini de la table boot, enregistrement de 34 octets).
func chipkeyFromHead(flash []byte) (uint16, error) {
	for _, e := range bootTable(flash) {
		if e.Name == "isd_config.ini" && e.Addr+e.Len <= uint32(len(flash)) && e.Len >= 34 {
			rec := flash[e.Addr : e.Addr+34]
			if CRC16(rec[:32]) == u16le(rec, 32) {
				return chipkeyDecode(rec[:32]), nil
			}
			return 0, errors.New("enregistrement de clé de puce endommagé")
		}
	}
	return 0, errors.New("isd_config.ini introuvable dans la zone boot")
}

// ---------- détection de l'identité produit ----------

var modelBases = []string{"FM-1", "MiniFM", "SMK-37", "MKE-P37"}

func isValidName(s string) bool {
	if len(s) < 2 || len(s) > 32 {
		return false
	}
	c0 := s[0]
	if !(c0 >= 'a' && c0 <= 'z' || c0 >= 'A' && c0 <= 'Z' || c0 >= '0' && c0 <= '9') {
		return false
	}
	if strings.HasSuffix(s, " ") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == ' ' || c == '.' || c == '_' || c == '+' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// identityOf : (modèle, numéro) si la chaîne est une identité produit reconnue.
func identityOf(s string) (model, number string, ok bool) {
	i := strings.LastIndex(s, "_")
	if i < 0 {
		return "", "", false
	}
	model, number = s[:i], s[i+1:]
	if !isValidName(model) || number == "" {
		return "", "", false
	}
	for j := 0; j < len(number); j++ {
		if number[j] < '0' || number[j] > '9' {
			return "", "", false
		}
	}
	for _, base := range modelBases {
		if strings.HasPrefix(model, base) {
			tail := model[len(base):]
			if tail == "" || tail[0] == ' ' || tail[0] == '+' {
				return model, number, true
			}
		}
	}
	return "", "", false
}

type rankKey struct{ nz, ln int; num, model string }

func rankOf(c identityCode) rankKey {
	if c.number == "000" {
		return rankKey{0, len(c.number), c.number, c.model}
	}
	return rankKey{1, len(c.number), c.number, c.model}
}

func better(a, b identityCode) bool {
	ra, rb := rankOf(a), rankOf(b)
	if ra.nz != rb.nz {
		return ra.nz > rb.nz
	}
	if ra.ln != rb.ln {
		return ra.ln > rb.ln
	}
	if ra.num != rb.num {
		return ra.num > rb.num
	}
	return ra.model > rb.model
}

type identityCode struct {
	full, model, number string
}

func printable(b byte) bool { return b >= 32 && b <= 126 }

// nulWords : chaînes bornées par NUL, finissant par du imprimable, 2..96 car.
func nulWords(data []byte) []string {
	var out []string
	for _, part := range strings.Split(string(data), "\x00") {
		start := 0
		for i := 0; i < len(part); i++ {
			if !printable(part[i]) {
				start = i + 1
			}
		}
		w := part[start:]
		if len(w) >= 2 && len(w) <= 96 {
			out = append(out, w)
		}
	}
	return out
}

// detectIdentity : l'identité du firmware installé, d'après les chaînes de
// l'application déchiffrée (méthode m-flasher : mots NUL autonomes d'abord,
// puis balayage des runs imprimables si aucun mot ne convient).
func detectIdentity(appPlain []byte) (best string, all []string) {
	var codes []identityCode
	for _, w := range nulWords(appPlain) {
		if m, n, ok := identityOf(w); ok {
			codes = append(codes, identityCode{w, m, n})
		}
	}
	if len(codes) == 0 {
		// runs imprimables ≥ 8 caractères, coupure des titres "ota-"
		for _, run := range printableRuns(appPlain, 8) {
			for _, part := range strings.Split(run, "ota-") {
				for _, base := range modelBases {
					at := 0
					for {
						i := strings.Index(part[at:], base)
						if i < 0 {
							break
						}
						i += at
						rest := part[i+len(base):]
						if !strings.HasPrefix(rest, "_") {
							at = i + len(base)
							continue
						}
						rest = rest[1:]
						n := 0
						for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
							n++
						}
						if n >= 3 {
							full := part[i : i+len(base)+1+n]
							if m, num, ok := identityOf(full); ok {
								codes = append(codes, identityCode{full, m, num})
							}
						}
						at = i + len(base)
					}
				}
			}
		}
	}
	// retirer les numéros "000" si d'autres existent
	var anyNonZero bool
	for _, c := range codes {
		if c.number != "000" {
			anyNonZero = true
			break
		}
	}
	if anyNonZero {
		var kept []identityCode
		for _, c := range codes {
			if c.number != "000" {
				kept = append(kept, c)
			}
		}
		codes = kept
	}
	// dédupliquer + choisir le meilleur
	seen := map[string]bool{}
	bc := identityCode{}
	for _, c := range codes {
		if !seen[c.full] {
			seen[c.full] = true
			all = append(all, c.full)
		}
		if bc.full == "" || better(c, bc) {
			bc = c
		}
	}
	if bc.full != "" {
		best = bc.full
	}
	return best, all
}

func printableRuns(data []byte, minLen int) []string {
	var out []string
	start := -1
	for i := 0; i <= len(data); i++ {
		if i < len(data) && printable(data[i]) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= minLen {
				out = append(out, string(data[start:i]))
			}
			start = -1
		}
	}
	return out
}

// stockIdentity : repli pour les firmwares officiels M-VAVE, qui n'embarquent
// pas leur code produit : (identité, adresse VM) connus de m-flasher firmware.rs.
func stockIdentity(model string, vm uint32) string {
	switch {
	case model == "FM-1" && vm == 0x94000:
		return "FM-1_014"
	case model == "FM-1" && vm == 0x93000:
		return "FM-1_015"
	case model == "FM-1" && vm == 0xBA000:
		return "FM-1_016"
	case model == "MiniFM" && vm == 0xBA000:
		return "MiniFM_016"
	case (model == "SMK-37 Pro" || model == "SMK-37 Elite") && vm == 0x9D000:
		return model + "_016"
	}
	return ""
}

// ---------- métadonnées M-Flasher ----------

type Meta struct {
	Model      string `json:"model"`
	Firmware   string `json:"firmware"`
	App        string `json:"app"`
	ChipKeyStr string `json:"chip key"`
	Flash      string `json:"flash"`
	UnitID     string `json:"unit id"`
	Bootloader string `json:"bootloader"`
	Loader     string `json:"loader"`
	SHA256     string `json:"sha256"`
	Saved      string `json:"saved"`
	Tool       string `json:"tool"`
}

func parseHex(s string) (uint16, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "0x")
	var v uint64
	_, err := fmt.Sscanf(s, "%x", &v)
	if err != nil || v > 0xFFFF {
		return 0, fmt.Errorf("clé de puce illisible : %q", s)
	}
	return uint16(v), nil
}
