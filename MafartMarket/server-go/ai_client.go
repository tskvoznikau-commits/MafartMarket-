package main

// Связь с C#-сервисом (MafartCatalog): ИИ переводит описание разработчика на 9 языков.
// Сервис слушает только 127.0.0.1; наружу виден один Go-сервер.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var catalogURL = flag.String("catalog", "http://127.0.0.1:5080", "internal URL of the C# AI service")

var aiHTTP = &http.Client{Timeout: 90 * time.Second}

// translateViaAI: sub — короткая подпись, desc — язык -> текст. Если у C#-сервиса нет ключа ИИ, desc пустой.
func translateViaAI(title, text string) (sub string, desc map[string]string, err error) {
	body, _ := json.Marshal(map[string]string{"name": title, "description": text})
	req, err := http.NewRequest("POST", strings.TrimRight(*catalogURL, "/")+"/api/translate", bytes.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if k := os.Getenv("MK_CATALOG_KEY"); k != "" {
		req.Header.Set("X-Mafart-Key", k)
	}
	resp, err := aiHTTP.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", nil, errors.New("ai service status " + resp.Status)
	}
	var out struct {
		AI   bool              `json:"ai"`
		Sub  string            `json:"sub"`
		Desc map[string]string `json:"desc"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", nil, err
	}
	if !out.AI {
		return "", nil, errors.New("ai disabled (no ANTHROPIC_API_KEY)")
	}
	return out.Sub, out.Desc, nil
}
