package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	fnote "github.com/transparency-dev/formats/note"
	flog "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

func must(err error) {
	if err != nil {
		fmt.Println("FAIL:", err)
		os.Exit(1)
	}
}

func main() {
	dir := os.Args[1]
	if len(os.Args) > 2 && os.Args[2] == "make" {
		makeGo(dir)
		return
	}
	cp, _ := os.ReadFile(dir + "/checkpoint")
	lv, _ := os.ReadFile(dir + "/log.vkey")
	wv, _ := os.ReadFile(dir + "/witness.vkeys")
	logV, err := note.NewVerifier(strings.TrimSpace(string(lv)))
	must(err)
	var others []note.Verifier
	for _, k := range strings.Split(strings.TrimSpace(string(wv)), "\n") {
		v, err := fnote.NewVerifier(k) // dispatches on key type: 0x04 Ed25519 cosig, 0x06 ML-DSA-44
		must(err)
		others = append(others, v)
	}
	c, _, n, err := flog.ParseCheckpoint(cp, "mnemoward.org/log/dev", logV, others...)
	must(err)
	fmt.Printf("Go parsed checkpoint: origin=%s size=%d\n", c.Origin, c.Size)
	fmt.Printf("Go verified signatures: %d of %d lines\n", len(n.Sigs), len(n.Sigs)+len(n.UnverifiedSigs))
	for _, s := range n.Sigs {
		if s.Name == "mnemoward.org/log/dev" {
			continue
		}
		ts, err := fnote.CoSigV1Timestamp(s)
		must(err)
		fmt.Printf("  cosig %s time %s\n", s.Name, ts.UTC().Format("2006-01-02T15:04:05Z"))
	}
	if len(n.UnverifiedSigs) != 0 {
		fmt.Println("FAIL: unverified signatures present")
		os.Exit(1)
	}
	var p struct {
		Size1, Size2 uint64
		Root1, Root2 string
		Proof       []string
		Incl        struct {
			Idx   uint64
			Leaf  string
			Proof []string
		}
	}
	b, _ := os.ReadFile(dir + "/proof.json")
	must(json.Unmarshal(b, &p))
	dec := func(s string) []byte { x, _ := base64.StdEncoding.DecodeString(s); return x }
	var pr, ip [][]byte
	for _, h := range p.Proof {
		pr = append(pr, dec(h))
	}
	for _, h := range p.Incl.Proof {
		ip = append(ip, dec(h))
	}
	must(proof.VerifyConsistency(rfc6962.DefaultHasher, p.Size1, p.Size2, pr, dec(p.Root1), dec(p.Root2)))
	must(proof.VerifyInclusion(rfc6962.DefaultHasher, p.Incl.Idx, p.Size2, dec(p.Incl.Leaf), ip, dec(p.Root2)))
	fmt.Println("Go verified our consistency proof 3->10 and inclusion proof 4/10: OK")
}

// Go side signs a checkpoint text given by JS: log key (0x01), Ed25519 cosigner (0x04), ML-DSA-44 cosigner (0x06).
func makeGo(dir string) {
	text, _ := os.ReadFile(dir + "/text")
	skey, vkey, err := note.GenerateKey(rand.Reader, "go.example/log")
	must(err)
	ls, err := note.NewSigner(skey)
	must(err)
	cskey, cvkey0, err := note.GenerateKey(rand.Reader, "go.example/w-ed")
	must(err)
	cs, err := fnote.NewSignerForCosignatureV1(cskey)
	must(err)
	mskey, mvkey, err := fnote.GenerateMLDSAKey("go.example/w-mldsa")
	must(err)
	ms, err := fnote.NewMLDSASigner(mskey)
	must(err)
	msg, err := note.Sign(&note.Note{Text: string(text)}, ls, cs, ms)
	must(err)
	os.WriteFile(dir+"/checkpoint", msg, 0o644)
	os.WriteFile(dir+"/log.vkey", []byte(vkey), 0o644)
	cvkey, err := fnote.VKeyToCosignatureV1(cvkey0)
	must(err)
	os.WriteFile(dir+"/witness.vkeys", []byte(cvkey+"\n"+mvkey), 0o644)
	fmt.Println("Go signed checkpoint with log + Ed25519 cosig + ML-DSA-44 cosig")
}
