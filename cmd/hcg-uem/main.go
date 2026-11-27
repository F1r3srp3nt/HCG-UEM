// Command hcg-uem runs the HCG UEM Service.
//
//	hcg-uem -config config/development.example.json
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/f1r3srp3nt/hcg-uem/console"
	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/api"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/config"
	"github.com/f1r3srp3nt/hcg-uem/internal/connect"
	"github.com/f1r3srp3nt/hcg-uem/internal/core"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
)

func main() {
	path := flag.String("config", "config/development.example.json", "configuration file (hcg.uem.config/1)")
	version := flag.Bool("version", false, "print the version and exit")
	bootstrap := flag.String("bootstrap-approve", "", "HOST CEREMONY (service stopped): approve the enrollment of the FIRST Administrative Device (approval ID, or \"list\")")
	operator := flag.String("operator", "", "bootstrap: name of the person performing the ceremony")
	reason := flag.String("reason", "", "bootstrap: reason recorded in the Audit Vault")
	flag.Parse()
	if *version {
		fmt.Println("hcg-uem", c.Version)
		return
	}
	if *bootstrap != "" {
		if err := runBootstrap(*path, *bootstrap, *operator, *reason); err != nil {
			log.Fatalf("hcg-uem bootstrap: %v", err)
		}
		return
	}
	if err := run(*path); err != nil {
		log.Fatalf("hcg-uem: %v", err)
	}
}

// runBootstrap opens the registry directly (the service must not be running)
// and applies the one-time first-administrator approval.
func runBootstrap(path, approvalID, operator, reason string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	alog, err := audit.OpenFile(filepath.Join(cfg.DataDir, "audit.jsonl"))
	if err != nil {
		return err
	}
	defer alog.Close()
	svc, err := core.New(core.DefaultConfig(cfg.Environment), registry.FileStore{Path: filepath.Join(cfg.DataDir, "registry.json")}, alog,
		&connect.DevVerifier{}, &connect.DevAuthority{})
	if err != nil {
		return err
	}
	if approvalID == "list" {
		for _, a := range svc.PendingApprovalsLocal() {
			fmt.Printf("%s  %-22s %s  (device %s, requested by %s)\n", a.ID, a.Kind, a.Summary, a.DeviceID, a.RequestedBy.ID)
		}
		return nil
	}
	a, err := svc.BootstrapApprove(approvalID, operator, reason)
	if err != nil {
		return err
	}
	fmt.Printf("bootstrap approved %s for device %s (%s)\n", a.ID, a.DeviceID, a.Status)
	return nil
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	var verifier connect.Verifier
	var authority connect.Authority
	switch cfg.HCGConnect.Mode {
	case "jwks":
		verifier = connect.NewJWKSVerifier(cfg.HCGConnect.Issuer, cfg.HCGConnect.JWKSURL, cfg.HCGConnect.TrustedClients)
		authority = connect.NewEcosystemAuthority(cfg.HCGConnect.EcosystemAPI)
		if len(cfg.HCGConnect.TrustedClients) == 0 {
			log.Printf("hcg-uem: WARNING no HCG Connect client is trusted; every signed-in request will be refused (hcg_connect_not_configured)")
		}
	case "development":
		log.Printf("hcg-uem: DEVELOPMENT identity mode: static tokens and grants; never use outside development")
		tokens := map[string]connect.Identity{}
		for tok, id := range cfg.HCGConnect.DevelopmentTokens {
			tokens[tok] = connect.Identity{Subject: id.Subject, Email: id.Email, AAL: id.AAL, App: "development", ClientID: "development"}
		}
		verifier = &connect.DevVerifier{Tokens: tokens}
		authority = &connect.DevAuthority{Grants: cfg.HCGConnect.DevelopmentGrants}
	}
	sc := core.DefaultConfig(cfg.Environment)
	for k, v := range cfg.Features {
		sc.Features[k] = v
	}
	sc.AdminOrganization = cfg.AdminOrganization
	sc.DeviceStatus = core.DeviceStatusConfig{Enabled: cfg.Integrations.DeviceStatus.Enabled, AllowedApps: cfg.Integrations.DeviceStatus.AllowedApps,
		TTL: time.Duration(cfg.Integrations.DeviceStatus.TTLSeconds) * time.Second}
	if sc.DeviceStatus.Enabled {
		log.Printf("hcg-uem: DRAFT device-status interface (hcg.uem.device-status/1) enabled for %s", cfg.Environment)
	}
	if len(sc.Features) == 0 {
		log.Printf("hcg-uem: no central App Access features are mapped; administrative operations are refused (permission_not_configured)")
	}
	alog, err := audit.OpenFile(filepath.Join(cfg.DataDir, "audit.jsonl"))
	if err != nil {
		return err
	}
	defer alog.Close()
	svc, err := core.New(sc, registry.FileStore{Path: filepath.Join(cfg.DataDir, "registry.json")}, alog, verifier, authority)
	if err != nil {
		return err
	}
	var consoleFS fs.FS
	if cfg.Console {
		consoleFS = console.FS()
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: api.New(svc, consoleFS, cfg.TrustProxyHeaders).Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	errc := make(chan error, 1)
	go func() {
		log.Printf("hcg-uem %s (%s) listening on %s", c.Version, cfg.Environment, cfg.Listen)
		if cfg.TLSCertFile != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-sig:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
	return nil
}
