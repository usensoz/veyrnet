package database

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/usensoz/veyrnet/internal/api"
)

func BenchmarkEnrollment(b *testing.B) {
	db, err := Open(b.Context(), filepath.Join(b.TempDir(), "controller.db"), true)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if err = db.Init(b.Context(), "10.0.0.0/8"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		_, token, err := db.CreateKey(b.Context(), time.Hour)
		if err != nil {
			b.Fatal(err)
		}
		_, key, err := api.NewKey()
		if err != nil {
			b.Fatal(err)
		}
		_, err = db.Enroll(b.Context(), api.Enrollment{Token: token, Name: "benchmark", PublicKey: key})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSync(b *testing.B) {
	db, err := Open(b.Context(), filepath.Join(b.TempDir(), "controller.db"), true)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if err := db.Init(b.Context(), "10.77.0.0/24"); err != nil {
		b.Fatal(err)
	}
	_, token, err := db.CreateKey(b.Context(), time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	_, key, err := api.NewKey()
	if err != nil {
		b.Fatal(err)
	}
	device, err := db.Enroll(b.Context(), api.Enrollment{Token: token, Name: "benchmark", PublicKey: key})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := db.Sync(b.Context(), device.Credential, "", 30); err != nil {
			b.Fatal(err)
		}
	}
}
