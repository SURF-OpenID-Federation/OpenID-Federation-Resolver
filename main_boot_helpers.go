package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"

	"resolver/pkg/adminaudit"
	"resolver/pkg/apitokens"
	"resolver/pkg/resolver"
)

func bootFederationResolver() {
	if err := loadConfig(); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	resolverConfig, err := buildResolverConfig()
	if err != nil {
		log.Fatalf("Failed to build resolver config: %v", err)
	}
	km, err := newKeyManager()
	if err != nil {
		log.Fatalf("Failed to initialize KeyManager: %v", err)
	}
	fedResolver, err = resolver.NewFederationResolverWithKeyManager(resolverConfig, km)
	if err != nil {
		log.Fatalf("Failed to create federation resolver: %v", err)
	}
	bootstrapDay2Config()
	if !config.PublicOnly {
		if _, err := apitokens.Init(config.DataPath); err != nil {
			log.Printf("[WARN] API token store: %v", err)
		}
		if _, err := adminaudit.Init(config.DataPath); err != nil {
			log.Printf("[WARN] admin audit store: %v", err)
		}
	}
}

func configureGinMode() {
	if config.Service.LogLevel == "debug" || os.Getenv("DEBUG") == "true" {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}
}

func startPublicServer() *http.Server {
	port := getEnvWithDefault("PORT", "8080")
	publicAddr := fmt.Sprintf("%s:%s", config.Service.Host, port)
	publicRouter := newHTTPEngine()
	if config.PublicOnly {
		setupPublicRoutes(publicRouter)
		setupNoRoute(publicRouter)
		log.Printf("PUBLIC_ONLY: protocol routes only on %s", publicAddr)
	} else if config.AdminPort != "" {
		setupPublicRoutes(publicRouter)
		setupNoRoute(publicRouter)
		log.Printf("Public (federation) listener on %s", publicAddr)
	} else {
		setupRoutes(publicRouter)
	}
	srv := newHTTPServer(publicAddr, publicRouter)
	go func() {
		log.Printf("Federation resolver listening on %s", publicAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Failed to start server: %v", err)
		}
	}()
	return srv
}

func startAdminServerIfConfigured() *http.Server {
	if config.AdminPort == "" || config.PublicOnly {
		return nil
	}
	adminAddr := fmt.Sprintf("%s:%s", config.Service.Host, config.AdminPort)
	adminRouter := newHTTPEngine()
	setupPublicRoutes(adminRouter)
	setupAdminRoutes(adminRouter)
	setupNoRoute(adminRouter)
	adminSrv := newHTTPServer(adminAddr, adminRouter)
	go func() {
		log.Printf("Admin listener (console, ops, TA register, metrics) on %s", adminAddr)
		if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Failed to start admin server: %v", err)
		}
	}()
	return adminSrv
}
