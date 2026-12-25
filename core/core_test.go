package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func envOr(k string) string { return os.Getenv(k) }

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("fichier de test indisponible (%s) : %v", p, err)
	}
	return b
}

func TestCRC16Vectors(t *testing.T) {
	if got := CRC16([]byte("123456789")); got != 0x31C3 {
		t.Errorf("CRC16 XMODEM : obtenu %#04x, attendu 0x31C3", got)
	}
}

func TestEncVector(t *testing.T) {
	got := encStream([]byte{0x00, 0x01, 0x02, 0xFF}, 0xFFFF)
	want := []byte{0xFF, 0xDE, 0x9D, 0xE0}
	if !bytes.Equal(got, want) {
		t.Errorf("enc : obtenu %x, attendu %x", got, want)
	}
}

func TestChipkeyFromHead(t *testing.T) {
	bin := mustRead(t, envOr("BACKUP_BIN"))
	key, err := chipkeyFromHead(bin)
	if err != nil {
		t.Fatalf("chipkey head : %v", err)
	}
	if key != 0x980F {
		t.Errorf("chipkey : obtenu %#06x, attendu 0x980F", key)
	}
}

func TestAppTableVM(t *testing.T) {
	bin := mustRead(t, envOr("BACKUP_BIN"))
	entries := appTable(bin, 0x980F)
	vm := vmAddr(entries)
	if vm != 0x93000 {
		t.Fatalf("VM : obtenu %#x, attendu 0x93000", vm)
	}
}

func TestDetectIdentity(t *testing.T) {
	bin := mustRead(t, envOr("BACKUP_BIN"))
	app := sfcDecrypt(bin[BOOT_AREA:0x93000], 0x980F)
	best, all := detectIdentity(app)
	if best != "FM-1_58010201" {
		t.Errorf("identité : obtenu %q (toutes: %v), attendu FM-1_58010201", best, all)
	}
}

func TestConvertRealBackupMatchesDelivered(t *testing.T) {
	bin := mustRead(t, envOr("BACKUP_BIN"))
	js := mustRead(t, envOr("BACKUP_JSON"))
	want := mustRead(t, envOr("DELIVERED_FWSC"))
	res, err := Convert(bin, js, Options{Identity: "FM-1_58010201", OutPath: filepath.Join(t.TempDir(), "ref.fwsc")})
	if err != nil {
		t.Fatalf("convert : %v", err)
	}
	// relire le paquet produit et comparer avec le .fwsc déjà livré
	got, err := os.ReadFile(res.OutPath)
	if err != nil {
		t.Fatalf("lecture sortie : %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("paquet produit ≠ paquet livré (%d vs %d octets)", len(got), len(want))
	}
}

func TestConvertAutoIdentity(t *testing.T) {
	bin := mustRead(t, envOr("BACKUP_BIN"))
	js := mustRead(t, envOr("BACKUP_JSON"))
	res, err := Convert(bin, js, Options{OutPath: filepath.Join(t.TempDir(), "auto.fwsc")})
	if err != nil {
		t.Fatalf("convert auto : %v", err)
	}
	if res.Identity != "FM-1_58010201" {
		t.Errorf("identité auto : %q", res.Identity)
	}
	if res.FlashSize != 0x93000 {
		t.Errorf("taille flash : %#x", res.FlashSize)
	}
}

func TestRoundTripDub120(t *testing.T) {
	raw := mustRead(t, envOr("REF_FWSC"))
	pkg, err := ParseUfw(raw)
	if err != nil {
		t.Fatalf("parse : %v", err)
	}
	if pkg.Identity != "FM-1_8010200" {
		t.Errorf("identité paquet référence : %q", pkg.Identity)
	}
	rebuilt, err := BuildUfw(pkg.Identity, []UfwFile{
		{0, "flash.bin", pkg.FlashBin},
		{100, "ota.bin", pkg.OTABin},
	})
	if err != nil {
		t.Fatalf("build : %v", err)
	}
	if !bytes.Equal(rebuilt, raw) {
		t.Errorf("round-trip non bit-exact (%d vs %d octets)", len(rebuilt), len(raw))
	}
}
