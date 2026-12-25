package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// RunCLI : mode ligne de commande (partagé Windows / autres OS).
// bintofwsc analyse <fichier.bin> [fichier.json]
// bintofwsc convertir <fichier.bin> [fichier.json] [-o sortie.fwsc] [--identite X] [--chargeur ref.fwsc] [--taille 0x93000]
// bintofwsc verifier <fichier.fwsc>
func RunCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 1
	}
	switch args[0] {
	case "analyse":
		return cliAnalyse(args[1:])
	case "convertir", "convert":
		return cliConvertir(args[1:])
	case "verifier", "verify":
		return cliVerifier(args[1:])
	case "aide", "help", "-h", "--help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "commande inconnue : %s\n\n", args[0])
		printUsage()
		return 1
	}
}

func printUsage() {
	fmt.Print(`BinToFwsc — convertit une sauvegarde M-Flasher (.bin + .json) en paquet .fwsc pour M-VAVE FM-1.

Commandes :
  analyse   <fichier.bin> [fichier.json]
            Analyse le backup : clé de puce, table application, identité produit.
  convertir <fichier.bin> [fichier.json] [options]
              -o <sortie.fwsc>           fichier de sortie (défaut : <bin>.fwsc)
              --identite <X>             identité du paquet (défaut : détection auto)
              --chargeur <ref.fwsc>      emprunter ota.bin à ce paquet de référence
              --taille <0x93000>         forcer la taille de l'image flash
  verifier  <fichier.fwsc>
            Vérifie un paquet .fwsc (structure, CRC, identité).
  aide      Cette aide.

Exemples :
  bintofwsc convertir fm1-20261225-181647.bin
  bintofwsc convertir fm1-backup.bin fm1-backup.json --identite FM-1_58010201
`)
}

func cliAnalyse(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage : analyse <fichier.bin> [fichier.json]")
		return 1
	}
	bin, err := readFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "lecture .bin :", err)
		return 1
	}
	var meta []byte
	if len(args) > 1 {
		if meta, err = readFile(args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "lecture .json :", err)
			return 1
		}
	}
	res, err := Analyze(bin, meta)
	if err != nil {
		fmt.Fprintln(os.Stderr, "analyse :", err)
		return 1
	}
	for _, l := range res.Log {
		fmt.Println(l)
	}
	if res.Identity != "" {
		fmt.Printf("Identité proposée : %s [%s]\n", res.Identity, res.IdentitySource)
	}
	return 0
}

func cliConvertir(args []string) int {
	opt := Options{}
	var positional []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-o", "--sortie":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "-o attend un chemin")
				return 1
			}
			opt.OutPath = args[i]
		case "--identite", "--identity":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--identite attend une valeur")
				return 1
			}
			opt.Identity = args[i]
		case "--chargeur", "--loader":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--chargeur attend un .fwsc de référence")
				return 1
			}
			opt.LoaderRefPath = args[i]
		case "--taille", "--flash-size":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--taille attend une valeur hexadécimale")
				return 1
			}
			opt.FlashSizeHex = args[i]
		default:
			positional = append(positional, args[i])
		}
	}
	if len(positional) < 1 {
		fmt.Fprintln(os.Stderr, "usage : convertir <fichier.bin> [fichier.json] [options]")
		return 1
	}
	opt.BinPath = positional[0]
	bin, err := readFile(opt.BinPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lecture .bin :", err)
		return 1
	}
	var meta []byte
	if len(positional) > 1 {
		if meta, err = readFile(positional[1]); err != nil {
			fmt.Fprintln(os.Stderr, "lecture .json :", err)
			return 1
		}
	}
	res, err := Convert(bin, meta, opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "conversion :", err)
		return 1
	}
	for _, l := range res.Log {
		fmt.Println(l)
	}
	fmt.Printf("\nTerminé : %s\n", res.OutPath)
	return 0
}

func cliVerifier(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage : verifier <fichier.fwsc>")
		return 1
	}
	raw, err := readFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "lecture :", err)
		return 1
	}
	pkg, err := ParseUfw(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "paquet invalide :", err)
		return 1
	}
	fmt.Printf("Paquet valide : identité %s, %d fichier(s)\n", pkg.Identity, len(pkg.Entries))
	for _, e := range pkg.Entries {
		fmt.Printf("  %-14s %-12s %8d o  CRC16 0x%04x\n", e.Name, e.Type, e.Size, e.CRC)
	}
	if pkg.FlashBin != nil {
		fmt.Printf("Image flash   : %d octets (0x%X), multiple de 4 Kio : %v\n",
			len(pkg.FlashBin), len(pkg.FlashBin), len(pkg.FlashBin)%SECTOR == 0)
	}
	for _, r := range pkg.Resources {
		fmt.Printf("Ressource     : %-14s %8d o  (adresse 0x%X)\n", r.Name, len(r.Data), r.Addr)
	}
	sum := sha256.Sum256(raw)
	fmt.Printf("SHA-256       : %s\n", hex.EncodeToString(sum[:]))
	if strings.Contains(pkg.Identity, " ") {
		fmt.Fprintln(os.Stderr, "remarque : l'identité contient un espace, vérifiez-la")
	}
	return 0
}
