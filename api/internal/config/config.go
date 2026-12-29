package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime configuration for the Mail Control API.
type Config struct {
	ListenAddr       string
	DMSContainerName string
	DMSFQDN          string
	DMSConfigDir     string
	DMSLogsDir       string
	SSLDir           string
	DockerHost       string
	ServerPublicIP   string
	WebmailURL       string
	DBPath           string
	OpenAPIPath      string
	AdminAPIKey      string
	AdminUsername    string
	AdminPassword    string
	JWTSecret        string
	CORSOrigins      []string
	RateLimitRPS     int
	ExecTimeout      time.Duration
	LogLevel         string
}

// Load reads configuration from environment variables with safe defaults.
func Load() *Config {
	return &Config{
		ListenAddr:       envOrDefault("API_LISTEN_ADDR", ":8080"),
		DMSContainerName: envOrDefault("DMS_CONTAINER_NAME", "mailserver"),
		DMSFQDN:          envOrDefault("DMS_FQDN", "mail.example.test"),
		DMSConfigDir:     envOrDefault("DMS_CONFIG_DIR", "/tmp/docker-mailserver"),
		DMSLogsDir:       envOrDefault("DMS_LOGS_DIR", "/var/log/mail"),
		SSLDir:           envOrDefault("API_SSL_DIR", "/etc/dms/custom-certs"),
		DockerHost:       envOrDefault("DOCKER_HOST", "tcp://docker-socket-proxy:2375"),
		ServerPublicIP:   strings.TrimSpace(os.Getenv("SERVER_PUBLIC_IP")),
		WebmailURL:       strings.TrimRight(envOrDefault("WEBMAIL_URL", "https://webmail.example.test"), "/"),
		DBPath:           envOrDefault("API_DB_PATH", "/var/lib/mail-api/mail-api.db"),
		OpenAPIPath:      envOrDefault("API_OPENAPI_PATH", "/etc/mail-api/openapi.yaml"),
		AdminAPIKey:      strings.TrimSpace(os.Getenv("API_ADMIN_KEY")),
		AdminUsername:    envOrDefault("API_ADMIN_USERNAME", "admin"),
		AdminPassword:    strings.TrimSpace(os.Getenv("API_ADMIN_PASSWORD")),
		JWTSecret:        strings.TrimSpace(os.Getenv("API_JWT_SECRET")),
		CORSOrigins:      splitCSV(envOrDefault("API_CORS_ORIGINS", "*")),
		RateLimitRPS:     envIntOrDefault("API_RATE_LIMIT_RPS", 30),
		ExecTimeout:      time.Duration(envIntOrDefault("API_EXEC_TIMEOUT_SEC", 30)) * time.Second,
		LogLevel:         strings.ToLower(envOrDefault("API_LOG_LEVEL", "info")),
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
