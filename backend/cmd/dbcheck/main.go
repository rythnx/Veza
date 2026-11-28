package main

import (
	"log"

	"github.com/rythnx/Veza/backend/internal/config"
	"github.com/rythnx/Veza/backend/internal/db"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	d, err := db.Connect(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("db error: %v", err)
	}
	defer d.Close()
}
