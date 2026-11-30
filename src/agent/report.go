package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"charm.land/fantasy"
	"github.com/charmbracelet/log"

	"fire_starter/src/matrix"
)

// confirmedFindingsHeader opens the confirmed-vulnerabilities section shared
// by the report input and the fallback summary.
const confirmedFindingsHeader = "Confirmed vulnerabilities detected during this engagement:\n\n"

// renderConfirmedFinding renders one confirmed vulnerability in the shared
// report format used by both confirmed-findings renderers.
func renderConfirmedFinding(v matrix.VulnInfo) string {
	return fmt.Sprintf("- Target Domain: %s\n  Finding: %s\n  Status: %s\n  Severity: %s\n  Date/Time: %s\n\n", v.TargetDomain, v.Finding, v.Status, v.Severity, v.DateTime.Format(time.RFC3339))
}

func buildConfirmedVulnerabilitiesSummary(vulns []matrix.VulnInfo) string {
	var confirmedFindings []matrix.VulnInfo
	for _, v := range vulns {
		if strings.ToLower(strings.TrimSpace(v.Status)) == matrix.VulnerabilityStatusConfirmed {
			confirmedFindings = append(confirmedFindings, v)
		}
	}

	var sb strings.Builder
	if len(confirmedFindings) > 0 {
		sb.WriteString(confirmedFindingsHeader)
		for _, v := range confirmedFindings {
			sb.WriteString(renderConfirmedFinding(v))
		}
	} else {
		sb.WriteString("No confirmed vulnerabilities were detected during the assessment.\n\n")
	}
	return sb.String()
}

func buildVulnerabilityReportInput(vulns []matrix.VulnInfo) (string, []matrix.VulnInfo) {
	var confirmedFindings []matrix.VulnInfo
	var informationalFindings []matrix.VulnInfo
	for _, v := range vulns {
		switch strings.ToLower(strings.TrimSpace(v.Status)) {
		case matrix.VulnerabilityStatusConfirmed:
			confirmedFindings = append(confirmedFindings, v)
		case matrix.VulnerabilityStatusInformational:
			informationalFindings = append(informationalFindings, v)
		}
	}

	var sb strings.Builder
	if len(confirmedFindings) > 0 {
		sb.WriteString(confirmedFindingsHeader)
		for _, v := range confirmedFindings {
			sb.WriteString(renderConfirmedFinding(v))
		}
	} else {
		sb.WriteString("No confirmed vulnerabilities were detected during the assessment.\n\n")
	}
	if len(informationalFindings) > 0 {
		sb.WriteString("Informational findings to append to the final report:\n\n")
		for _, v := range informationalFindings {
			sb.WriteString(fmt.Sprintf("- Target Domain: %s\n  Finding: %s\n  Status: %s\n  Severity: %s\n  Date/Time: %s\n\n", v.TargetDomain, v.Finding, v.Status, v.Severity, v.DateTime.Format(time.RFC3339)))
		}
	} else {
		sb.WriteString("No informational findings were recorded during the assessment.\n")
	}
	return sb.String(), informationalFindings
}

func appendInformationalFindings(reportStr string, informationalFindings []matrix.VulnInfo) string {
	var informationalSection strings.Builder
	informationalSection.WriteString("\n\n## Informational Findings\n\n")
	if len(informationalFindings) == 0 {
		informationalSection.WriteString("No informational findings were recorded.\n")
	} else {
		for _, v := range informationalFindings {
			informationalSection.WriteString(fmt.Sprintf("- **%s** [%s]: %s\n", v.TargetDomain, v.Severity, v.Finding))
		}
	}
	return reportStr + informationalSection.String()
}

// saveTargetReport sets the target_reporting_<target> knowledge-graph context
// value, marking the target as transitioned into the reporting phase.
func saveTargetReport(kg *matrix.KnowledgeGraph, target string) {
	log.Infof("Assessment completed for target: %s. Transitioned to reporting phase.", target)
	if kg != nil {
		kg.SetContextValue(fmt.Sprintf("target_reporting_%s", target), true)
	}
}

// collectReportVulnerabilities loads the final vulnerability list for the
// report. Query failures degrade to a placeholder summary line.
func collectReportVulnerabilities() (string, []matrix.VulnInfo, []matrix.VulnInfo) {
	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		log.Warnf("Failed to query vulnerabilities: %v", err)
		return "Error retrieving vulnerabilities from database.", nil, nil
	}
	vulnsListStr, informationalFindings := buildVulnerabilityReportInput(vulns)
	return vulnsListStr, informationalFindings, vulns
}

// generateNarrativeReport asks the LLM for the executive narrative and returns
// the concatenated text, or "" when generation failed.
func generateNarrativeReport(ctx context.Context, model fantasy.LanguageModel, vulnsListStr string) string {
	if model == nil {
		return ""
	}
	log.Infof("Generating final executive report via LLM...")
	reportPrompt := fmt.Sprintf("You are an expert security consultant. The red team engagement has concluded. Review the following confirmed vulnerabilities and informational findings. Write a comprehensive final executive summary and technical report. Your report should be formatted in markdown. Do NOT include any reproduction steps, commands, or code in the final report; focus on summarizing the scope, targets, and findings. Do not promote candidate or disproven findings into vulnerabilities.\n\n%s", vulnsListStr)
	resp, err := model.Generate(ctx, fantasy.Call{
		Prompt: []fantasy.Message{
			{Role: "system", Content: []fantasy.MessagePart{fantasy.TextPart{Text: "You write final executive security reports."}}},
			fantasy.NewUserMessage(reportPrompt),
		},
	})
	if err != nil {
		log.Errorf("Failed to generate final report via LLM: %v", err)
		return ""
	}
	var reportStr string
	for _, c := range resp.Content {
		if tc, ok := c.(fantasy.TextContent); ok {
			reportStr += tc.Text
		}
	}
	return reportStr
}

// generateFinalReport produces the final executive report, appends the
// informational findings section and a redacted knowledge-graph dump, and
// writes it to fire_starter_report.md with owner-only permissions (0600) so
// engagement details stay private.
func generateFinalReport(ctx context.Context, env *agentEnv) string {
	vulnsListStr, informationalFindings, vulns := collectReportVulnerabilities()

	reportStr := generateNarrativeReport(ctx, env.model, vulnsListStr)

	if reportStr == "" {
		confirmedSummary := buildConfirmedVulnerabilitiesSummary(vulns)
		reportStr = "# Final Report\n\n**Engagement Completed (Failed to generate narrative report).**\n\n" + confirmedSummary
	}

	reportStr = appendInformationalFindings(reportStr, informationalFindings)

	if rawGraph, err := env.kg.ToRedactedJSON(""); err == nil {
		reportStr += "\n\n## Knowledge Graph Dump\n\n```json\n" + string(rawGraph) + "\n```\n"
	}

	reportPath := "fire_starter_report.md"
	var finalReport string
	if err := os.WriteFile(reportPath, []byte(reportStr), 0600); err != nil {
		log.Errorf("Failed to save report: %v", err)
		finalReport = fmt.Sprintf("Error saving report to %s: %v", reportPath, err)
	} else {
		log.Infof("Saved report to: %s", reportPath)
		finalReport = fmt.Sprintf("Report successfully saved to: %s", reportPath)
	}

	writeMachineReadableExports(vulns)

	return finalReport
}

// exportFinding is the machine-readable record shape of one resolved finding
// in fire_starter_findings.json. Like the markdown report, it carries
// unredacted evidence by design and is written owner-only.
type exportFinding struct {
	VulnID          string    `json:"vuln_id"`
	TargetDomain    string    `json:"target_domain"`
	Finding         string    `json:"finding"`
	Status          string    `json:"status"`
	Severity        string    `json:"severity"`
	CVSSVector      string    `json:"cvss_vector"`
	CVSSScore       float64   `json:"cvss_score"`
	AttackTechnique string    `json:"attack_technique"`
	Exploitable     string    `json:"exploitable"`
	DateTime        string    `json:"date_time"`
	PoC             exportPoC `json:"poc"`
}

// exportPoC mirrors core.ProofOfConcept for the stored evidence: the PoC
// description and request are recovered from test_code, the response and HTTP
// status come from the schema-v6 evidence columns.
type exportPoC struct {
	Description string `json:"description"`
	Request     string `json:"request"`
	Response    string `json:"response"`
	StatusCode  int    `json:"status_code"`
}

// splitPoCTestCode splits the stored test_code into the PoC description and
// request, matching the format AddTestCase writes: "Description\nRequest"
// blocks joined by blank lines. Unparseable test codes degrade to the whole
// string as the description with no request.
func splitPoCTestCode(testCode string) (description, request string) {
	trimmed := strings.TrimSpace(testCode)
	if trimmed == "" {
		return "", ""
	}
	firstBlock := trimmed
	if idx := strings.Index(trimmed, "\n\n"); idx >= 0 {
		firstBlock = trimmed[:idx]
	}
	if nl := strings.Index(firstBlock, "\n"); nl >= 0 {
		return strings.TrimSpace(firstBlock[:nl]), strings.TrimSpace(firstBlock[nl+1:])
	}
	return firstBlock, ""
}

// buildExportFinding maps one stored finding onto the export record.
func buildExportFinding(v matrix.VulnInfo) exportFinding {
	description, request := splitPoCTestCode(v.TestCode)
	return exportFinding{
		VulnID:          v.VulnID,
		TargetDomain:    v.TargetDomain,
		Finding:         v.Finding,
		Status:          v.Status,
		Severity:        v.Severity,
		CVSSVector:      v.CVSSVector,
		CVSSScore:       v.CVSSScore,
		AttackTechnique: v.AttackTechnique,
		Exploitable:     v.Exploitable,
		DateTime:        v.DateTime.Format(time.RFC3339),
		PoC: exportPoC{
			Description: description,
			Request:     request,
			Response:    v.PoCResponse,
			StatusCode:  v.PoCStatus,
		},
	}
}

// exportFindingsJSON renders the resolved findings as the
// fire_starter_findings.json payload.
func exportFindingsJSON(resolved []matrix.VulnInfo) ([]byte, error) {
	findings := make([]exportFinding, 0, len(resolved))
	for _, v := range resolved {
		findings = append(findings, buildExportFinding(v))
	}
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// SARIF 2.1.0 container types covering only the fields fire_starter emits.
type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri"`
}

type sarifResult struct {
	RuleID       string                 `json:"ruleId"`
	Level        string                 `json:"level"`
	Message      sarifMessage           `json:"message"`
	Locations    []sarifLocation        `json:"locations"`
	Properties   sarifResultProperties  `json:"properties"`
	Fingerprints sarifResultFingerprint `json:"fingerprints"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
}

type sarifResultProperties struct {
	Severity   string  `json:"severity"`
	Status     string  `json:"status"`
	CVSSVector string  `json:"cvss_vector"`
	CVSSScore  float64 `json:"cvss_score"`
}

type sarifResultFingerprint struct {
	VulnID string `json:"vuln_id"`
}

// sarifLevel maps a finding severity onto a SARIF result level: critical and
// high findings are errors, medium and low are warnings, everything else is a
// note.
func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case matrix.VulnerabilitySeverityCritical, matrix.VulnerabilitySeverityHigh:
		return "error"
	case matrix.VulnerabilitySeverityMedium, matrix.VulnerabilitySeverityLow:
		return "warning"
	default:
		return "note"
	}
}

// exportFindingsSARIF renders the resolved findings as a SARIF 2.1.0
// document.
func exportFindingsSARIF(resolved []matrix.VulnInfo) ([]byte, error) {
	results := make([]sarifResult, 0, len(resolved))
	for _, v := range resolved {
		ruleID := v.AttackTechnique
		if ruleID == "" {
			ruleID = v.VulnID
		}
		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   sarifLevel(v.Severity),
			Message: sarifMessage{Text: v.Finding},
			Locations: []sarifLocation{
				{LogicalLocations: []sarifLogicalLocation{{Name: v.TargetDomain}}},
			},
			Properties: sarifResultProperties{
				Severity:   v.Severity,
				Status:     v.Status,
				CVSSVector: v.CVSSVector,
				CVSSScore:  v.CVSSScore,
			},
			Fingerprints: sarifResultFingerprint{VulnID: v.VulnID},
		})
	}
	report := sarifReport{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "fire_starter",
						InformationURI: "https://github.com/damicoac/fire_starter",
					},
				},
				Results: results,
			},
		},
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// writeMachineReadableExports writes the machine-readable companions of the
// final markdown report: fire_starter_findings.json (full finding records,
// including unredacted PoC evidence) and fire_starter_findings.sarif (SARIF
// 2.1.0). Both are written owner-only next to the markdown report and only
// when at least one resolved finding exists.
func writeMachineReadableExports(vulns []matrix.VulnInfo) {
	resolved := matrix.FilterResolvedVulnerabilities(vulns)
	if len(resolved) == 0 {
		return
	}

	if data, err := exportFindingsJSON(resolved); err != nil {
		log.Errorf("Failed to build fire_starter_findings.json: %v", err)
	} else if err := os.WriteFile("fire_starter_findings.json", data, 0600); err != nil {
		log.Errorf("Failed to save fire_starter_findings.json: %v", err)
	} else {
		log.Infof("Saved findings export to: fire_starter_findings.json")
	}

	if data, err := exportFindingsSARIF(resolved); err != nil {
		log.Errorf("Failed to build fire_starter_findings.sarif: %v", err)
	} else if err := os.WriteFile("fire_starter_findings.sarif", data, 0600); err != nil {
		log.Errorf("Failed to save fire_starter_findings.sarif: %v", err)
	} else {
		log.Infof("Saved SARIF export to: fire_starter_findings.sarif")
	}
}
