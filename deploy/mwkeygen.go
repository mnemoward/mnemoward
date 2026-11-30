package main

import (
	"crypto/rand"
	"fmt"
	"os"

	"golang.org/x/mod/sumdb/note"
)

func main() {
	skey, vkey, err := note.GenerateKey(rand.Reader, os.Args[1])
	if err != nil { panic(err) }
	if err := os.WriteFile(os.Args[2], []byte(skey), 0600); err != nil { panic(err) }
	if err := os.WriteFile(os.Args[3], []byte(vkey+"\n"), 0644); err != nil { panic(err) }
	fmt.Println(vkey)
}
