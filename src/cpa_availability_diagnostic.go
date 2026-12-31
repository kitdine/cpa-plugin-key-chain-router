package main

import (
	"encoding/json"
	"strings"
)

type hostAuthModelsEntryV4 struct {
	ID       string   `json:"id"`
	Provider string   `json:"provider"`
	Models   []string `json:"models"`
}

// Optional read-only RPC, supported by the current CPA v8 host. Older hosts
// or a failed callback leave model registration unknown. Never use this
// snapshot to override CPA scheduler authorization or change credentials.
func diagnosticAuthModelsV4() []hostAuthModelsEntryV4 {
	raw, err := callHost(methodHostAuthModels, map[string]any{})
	if err != nil {
		return nil
	}
	var response struct {
		Credentials []hostAuthModelsEntryV4 `json:"credentials"`
	}
	if json.Unmarshal(raw, &response) != nil {
		return nil
	}
	return response.Credentials
}

func diagnosticModelRegistrationV4(entries []hostAuthModelsEntryV4, provider, authID, model string) (known, registered bool) {
	if strings.TrimSpace(provider) == "" || strings.TrimSpace(authID) == "" || strings.TrimSpace(model) == "" {
		return false, false
	}
	// CPA may strip a thinking suffix or resolve a wildcard alias; don't
	// claim an unsupported model for complex execution identifiers.
	if strings.ContainsAny(model, "()") {
		return false, false
	}
	var matched *hostAuthModelsEntryV4
	for i := range entries {
		a := &entries[i]
		if strings.TrimSpace(a.ID) != authID || !strings.EqualFold(strings.TrimSpace(a.Provider), strings.TrimSpace(provider)) {
			continue
		}
		if matched != nil {
			return false, false
		}
		matched = a
	}
	if matched == nil || matched.Models == nil {
		return false, false
	}
	for _, name := range matched.Models {
		if strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(model)) {
			return true, true
		}
	}
	return true, false
}

func candidateDiagnosticReasonsV4(cpa cpaCredentialDiagnosticV10, identityMissing bool, modelKnown, modelRegistered bool) []string {
	var reasons []string
	if identityMissing {
		reasons = append(reasons, "无法解析精确 CPA 凭据身份")
	}
	if cpa.RuntimeKnown && cpa.Disabled {
		reasons = append(reasons, "CPA 凭据已禁用（不等同于 KCR 候选开关）")
	} else if cpa.RuntimeKnown && cpa.Unavailable {
		reasons = append(reasons, "CPA 当前标记该凭据不可用")
	}
	if modelKnown && !modelRegistered {
		reasons = append(reasons, "目标模型未在该精确 CPA 凭据上注册（检查模型排除和别名配置）")
	}
	return reasons
}
