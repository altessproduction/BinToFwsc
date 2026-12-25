//go:build windows
// +build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/altessproduction/BinToFwsc/core"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

// fermer la console héritée du double-clic (mode GUI) ; conservée en mode CLI
func freeConsole() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	kernel32.NewProc("FreeConsole").Call()
}

func main() {
	if len(os.Args) > 1 {
		os.Exit(core.RunCLI(os.Args[1:]))
	}
	freeConsole()
	runGUI()
}

var (
	mw      *walk.MainWindow
	leBin   *walk.LineEdit
	leJSON  *walk.LineEdit
	leOut   *walk.LineEdit
	leIdent *walk.LineEdit
	leTaille *walk.LineEdit
	leRef   *walk.LineEdit
	rbEmbed *walk.RadioButton
	rbFile  *walk.RadioButton
	teLog   *walk.TextEdit
)

func appendLog(lines []string) {
	teLog.SetText(strings.Join(lines, "\r\n"))
}

func showErr(err error) {
	walk.MsgBox(mw, "Erreur", err.Error(), walk.MsgBoxIconError)
}

func browseBin() {
	d := new(walk.FileDialog)
	d.Title = "Choisir la sauvegarde M-Flasher (.bin)"
	d.Filter = "Sauvegarde M-Flasher (*.bin)|*.bin|Tous les fichiers (*.*)|*.*"
	accepted, err := d.ShowOpen(mw)
	if err != nil || !accepted || d.FilePath == "" {
		return
	}
	p := d.FilePath
	leBin.SetText(p)
	if j := strings.TrimSuffix(p, ".bin") + ".json"; leJSON.Text() == "" {
		if _, e := os.Stat(j); e == nil {
			leJSON.SetText(j)
		}
	}
	if leOut.Text() == "" {
		leOut.SetText(strings.TrimSuffix(p, ".bin") + ".fwsc")
	}
}

func browseJSON() {
	d := new(walk.FileDialog)
	d.Title = "Choisir le journal M-Flasher (.json)"
	d.Filter = "Journal M-Flasher (*.json)|*.json|Tous les fichiers (*.*)|*.*"
	accepted, err := d.ShowOpen(mw)
	if err != nil || !accepted || d.FilePath == "" {
		return
	}
	leJSON.SetText(d.FilePath)
}

func browseRef() {
	d := new(walk.FileDialog)
	d.Title = "Choisir un paquet de référence (.fwsc) pour emprunter le chargeur"
	d.Filter = "Paquet firmware (*.fwsc)|*.fwsc|Tous les fichiers (*.*)|*.*"
	accepted, err := d.ShowOpen(mw)
	if err != nil || !accepted || d.FilePath == "" {
		return
	}
	leRef.SetText(d.FilePath)
}

func browseOut() {
	d := new(walk.FileDialog)
	d.Title = "Enregistrer le paquet .fwsc sous…"
	d.Filter = "Paquet firmware (*.fwsc)|*.fwsc"
	accepted, err := d.ShowSave(mw)
	if err != nil || !accepted || d.FilePath == "" {
		return
	}
	p := d.FilePath
	if !strings.HasSuffix(strings.ToLower(p), ".fwsc") {
		p += ".fwsc"
	}
	leOut.SetText(p)
}

func readInput() (bin, meta []byte, err error) {
	bp := strings.TrimSpace(leBin.Text())
	if bp == "" {
		return nil, nil, fmt.Errorf("choisissez d'abord la sauvegarde .bin de M-Flasher")
	}
	if bin, err = os.ReadFile(bp); err != nil {
		return nil, nil, fmt.Errorf("lecture du .bin : %v", err)
	}
	if jp := strings.TrimSpace(leJSON.Text()); jp != "" {
		if meta, err = os.ReadFile(jp); err != nil {
			return nil, nil, fmt.Errorf("lecture du .json : %v", err)
		}
	}
	return bin, meta, nil
}

func loaderRefPath() string {
	if rbFile.Checked() {
		return strings.TrimSpace(leRef.Text())
	}
	return ""
}

func onAnalyse() {
	bin, meta, err := readInput()
	if err != nil {
		showErr(err)
		return
	}
	res, err := core.Analyze(bin, meta)
	if err != nil {
		showErr(err)
		return
	}
	if res.Identity != "" {
		leIdent.SetText(res.Identity)
	}
	leTaille.SetText(fmt.Sprintf("0x%X", res.FlashSize))
	appendLog(res.Log)
}

func onConvert() {
	bin, meta, err := readInput()
	if err != nil {
		showErr(err)
		return
	}
	opt := core.Options{
		BinPath:       strings.TrimSpace(leBin.Text()),
		JSONPath:      strings.TrimSpace(leJSON.Text()),
		OutPath:       strings.TrimSpace(leOut.Text()),
		Identity:      strings.TrimSpace(leIdent.Text()),
		LoaderRefPath: loaderRefPath(),
		FlashSizeHex:  strings.TrimSpace(leTaille.Text()),
	}
	res, err := core.Convert(bin, meta, opt)
	if err != nil {
		showErr(err)
		return
	}
	appendLog(res.Log)
	walk.MsgBox(mw, "Conversion terminée",
		fmt.Sprintf("Paquet créé :\n%s\n\nIdentité : %s\nTaille : %d octets",
			res.OutPath, res.Identity, res.OutputSize),
		walk.MsgBoxIconInformation)
}

func runGUI() {
	err := MainWindow{
		AssignTo: &mw,
		Title:    "BinToFwsc — sauvegarde M-Flasher → paquet .fwsc (M-VAVE FM-1)",
		MinSize:  Size{Width: 720, Height: 660},
		Size:     Size{Width: 780, Height: 720},
		Layout:   VBox{Margins: Margins{Left: 12, Top: 12, Right: 12, Bottom: 12}},
		Children: []Widget{
			GroupBox{
				Title:  "1. Fichiers d'entrée (M-Flasher)",
				Layout: Grid{Columns: 3, Spacing: 8},
				Children: []Widget{
					Label{Text: "Sauvegarde .bin :"},
					LineEdit{AssignTo: &leBin, CueBanner: "fm1-20261225-181647.bin"},
					PushButton{Text: "Parcourir…", OnClicked: browseBin},
					Label{Text: "Journal .json :"},
					LineEdit{AssignTo: &leJSON, CueBanner: "fm1-20261225-181647.json (facultatif)"},
					PushButton{Text: "Parcourir…", OnClicked: browseJSON},
				},
			},
			GroupBox{
				Title:  "2. Firmware (prérempli par « Analyser », modifiable)",
				Layout: Grid{Columns: 3, Spacing: 8},
				Children: []Widget{
					Label{Text: "Identité produit :"},
					LineEdit{AssignTo: &leIdent, CueBanner: "FM-1_58010201"},
					Label{Text: "modèle_numéro"},
					Label{Text: "Taille de l'image :"},
					LineEdit{AssignTo: &leTaille, CueBanner: "0x93000"},
					Label{Text: "automatique (VM du firmware)"},
				},
			},
			GroupBox{
				Title:  "3. Chargeur de mise à jour (ota.bin)",
				Layout: VBox{},
				Children: []Widget{
					RadioButton{AssignTo: &rbEmbed, Text: "Chargeur embarqué (génération Felucca / fm1-base 1.2.0)", OnClicked: func() { leRef.SetEnabled(false) }},
					RadioButton{AssignTo: &rbFile, Text: "Emprunter le chargeur d'un paquet de référence :", OnClicked: func() { leRef.SetEnabled(true) }},
					Composite{
						Layout: Grid{Columns: 2, Spacing: 8},
						Children: []Widget{
							LineEdit{AssignTo: &leRef, CueBanner: "reference.fwsc (officiel M-VAVE ou community)"},
							PushButton{Text: "Parcourir…", OnClicked: browseRef},
						},
					},
					Label{Text: "Sans effet pour l'installation USB via M-Flasher (il n'écrit que la zone application)."},
				},
			},
			GroupBox{
				Title:  "4. Sortie",
				Layout: Grid{Columns: 3, Spacing: 8},
				Children: []Widget{
					Label{Text: "Paquet .fwsc :"},
					LineEdit{AssignTo: &leOut, CueBanner: "fm1-20261225-181647.fwsc"},
					PushButton{Text: "Parcourir…", OnClicked: browseOut},
				},
			},
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					PushButton{Text: "Analyser", MinSize: Size{Width: 110}, OnClicked: onAnalyse},
					PushButton{Text: "Convertir en .fwsc", MinSize: Size{Width: 160}, OnClicked: onConvert},
					HSpacer{},
				},
			},
			GroupBox{
				Title:  "Journal",
				Layout: VBox{},
				Children: []Widget{
					TextEdit{AssignTo: &teLog, ReadOnly: true, VScroll: true, MinSize: Size{Height: 180}},
				},
			},
		},
	}.Create()
	if err != nil {
		walk.MsgBox(nil, "Erreur", fmt.Sprintf("impossible de créer la fenêtre : %v", err), walk.MsgBoxIconError)
		os.Exit(1)
	}
	rbEmbed.SetChecked(true)
	leRef.SetEnabled(false)
	mw.Run()
}
