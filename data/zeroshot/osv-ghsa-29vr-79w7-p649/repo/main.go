package main

import (
	"flag"
	"log"
	"net/http"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	root := flag.String("root", ".", "studio root directory (holds projects/, data/, bin/)")
	flag.Parse()

	srv, err := NewServer(*root)
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}
	log.Printf("Scraper Studio listening on http://localhost%s (root %s)", *addr, srv.root)
	log.Fatal(http.ListenAndServe(*addr, srv.routes()))
}
