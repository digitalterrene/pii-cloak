/**
 * Go client example consuming the PII Shield FastAPI backend (mask + unmask).
 * Run: PII_SHIELD_URL=http://localhost:8080 PII_SHIELD_API_KEY=... go run main.go
 */
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
)

type maskRequest struct {
	Payload     any    `json:"payload"`
	Preset      string `json:"preset,omitempty"`
	ReturnVault bool   `json:"return_vault"`
}

type maskResponse struct {
	Masked           string `json:"masked"`
	EntitiesDetected int    `json:"entities_detected"`
	VaultEnvelope    string `json:"vault_envelope"`
}

type unmaskRequest struct {
	Payload       string `json:"payload"`
	VaultEnvelope string `json:"vault_envelope"`
}

type unmaskResponse struct {
	Unmasked string `json:"unmasked"`
}

func postJSON(baseURL, path, apiKey string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return json.Unmarshal(raw, out)
}

func main() {
	baseURL := os.Getenv("PII_SHIELD_URL")
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	apiKey := os.Getenv("PII_SHIELD_API_KEY")

	var masked maskResponse
	err := postJSON(baseURL, "/v1/mask", apiKey, maskRequest{
		Payload:     "Contact Sarah Mokoena at sarah@example.co.za or +27 82 555 0199.",
		Preset:      "popia",
		ReturnVault: true,
	}, &masked)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Masked (%d entities): %s\n", masked.EntitiesDetected, masked.Masked)

	var unmasked unmaskResponse
	err = postJSON(baseURL, "/v1/unmask", apiKey, unmaskRequest{
		Payload:       masked.Masked,
		VaultEnvelope: masked.VaultEnvelope,
	}, &unmasked)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Unmasked: %s\n", unmasked.Unmasked)
}
