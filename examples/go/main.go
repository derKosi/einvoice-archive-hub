package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type ValidateResponse struct {
	Valid    bool   `json:"valid"`
	Scenario string `json:"scenario"`
	SpecID   string `json:"spec_id"`
}

type IngestResponse struct {
	DocID    string `json:"doc_id"`
	Valid    bool   `json:"valid"`
	Scenario string `json:"scenario"`
	ViewURL  string `json:"view_url"`
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func postInvoice(client *http.Client, url, token, contentType, filename string, data []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if filename != "" {
		req.Header.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

func main() {
	baseURL := strings.TrimRight(envOr("EAH_URL", "http://127.0.0.1:8731"), "/")
	token := os.Getenv("EAH_TOKEN")
	tenant := strings.TrimSpace(os.Getenv("EAH_TENANT"))
	prefix := ""
	if tenant != "" {
		prefix = "/t/" + tenant
	}

	invoicePath := "../../data/kosuit-testsuite/01.01a-INVOICE_uncefact.xml"
	if len(os.Args) > 1 {
		invoicePath = os.Args[1]
	}

	data, err := os.ReadFile(invoicePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", invoicePath, err)
		os.Exit(1)
	}

	contentType := "application/xml"
	if strings.HasSuffix(strings.ToLower(invoicePath), ".pdf") {
		contentType = "application/pdf"
	}

	client := &http.Client{}

	// 1. Validate
	valRaw, err := postInvoice(client, baseURL+"/api/validate", token, contentType, "", data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "validate error: %v\n", err)
		os.Exit(1)
	}
	var valResp ValidateResponse
	if err := json.Unmarshal(valRaw, &valResp); err != nil {
		fmt.Fprintf(os.Stderr, "decode validate response: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Validated: valid=%v scenario=%s spec_id=%s\n", valResp.Valid, valResp.Scenario, valResp.SpecID)

	// 2. Ingest
	ingRaw, err := postInvoice(
		client,
		baseURL+prefix+"/api/ingest",
		token,
		contentType,
		filepath.Base(invoicePath),
		data,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ingest error: %v\n", err)
		os.Exit(1)
	}
	var ingResp IngestResponse
	if err := json.Unmarshal(ingRaw, &ingResp); err != nil {
		fmt.Fprintf(os.Stderr, "decode ingest response: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Archived: doc_id=%s valid=%v view_url=%s%s\n", ingResp.DocID, ingResp.Valid, baseURL, ingResp.ViewURL)
}
