package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
	var sb strings.Builder
	sb.WriteString(buildConfirmedVulnerabilitiesSummary(vulns))

	var informationalFindings []matrix.VulnInfo
	for _, v := range vulns {
		if strings.ToLower(strings.TrimSpace(v.Status)) == matrix.VulnerabilityStatusInformational {
			informationalFindings = append(informationalFindings, v)
		}
	}
	if len(informationalFindings) > 0 {
		sb.WriteString("Informational findings (already appended verbatim to the report as a separate section; summarize them in at most one short paragraph and never restate them row by row):\n\n")
		for _, v := range informationalFindings {
			sb.WriteString(renderConfirmedFinding(v))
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

// portlessHost reduces a target domain to its bare host identity for report
// dedup: any path/query/fragment suffix is cut (h.com/admin → h.com),
// userinfo is stripped (user:pass@h1.com → h1.com — net.SplitHostPort would
// otherwise split at the colon inside the credentials and reduce the host to
// the username), then the trailing :port is removed (h.com:8080 → h.com,
// [::1]:8080 → ::1). Hosts that differ only by port or path dedupe to the
// same report group; unparseable values pass through trimmed.
func portlessHost(domain string) string {
	host := strings.TrimSpace(domain)
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if at := strings.LastIndex(host, "@"); at != -1 {
		host = host[at+1:]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSpace(host)
}

// severityRank orders severities for dedup survivor selection, from unknown
// (0) to critical (5). Unrecognized severities rank as unknown.
func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case matrix.VulnerabilitySeverityCritical:
		return 5
	case matrix.VulnerabilitySeverityHigh:
		return 4
	case matrix.VulnerabilitySeverityMedium:
		return 3
	case matrix.VulnerabilitySeverityLow:
		return 2
	case matrix.VulnerabilitySeverityInformational:
		return 1
	default:
		return 0
	}
}

// statusRank orders statuses for dedup survivor selection: confirmed (2)
// outranks informational (1); everything else ties at 0.
func statusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case matrix.VulnerabilityStatusConfirmed:
		return 2
	case matrix.VulnerabilityStatusInformational:
		return 1
	default:
		return 0
	}
}

// betterDedupSurvivor reports whether candidate should replace current as its
// dedup group's survivor: highest status rank wins (a resolved duplicate must
// outrank an unresolved one so status-filtered outputs never lose the
// finding), then highest severity, then the earliest DateTime. Remaining ties
// keep the current (earlier first-appearance) row.
func betterDedupSurvivor(candidate, current matrix.VulnInfo) bool {
	if cst, sst := statusRank(candidate.Status), statusRank(current.Status); cst != sst {
		return cst > sst
	}
	if cs, ss := severityRank(candidate.Severity), severityRank(current.Severity); cs != ss {
		return cs > ss
	}
	return candidate.DateTime.Before(current.DateTime)
}

// DedupVulnerabilitiesDeterministic collapses duplicate vulnerability rows for
// reporting: rows whose pathless, portless host and canonical finding text
// match are treated as one logical finding. Each group's survivor keeps its
// own data unchanged — highest status rank, then severity, then earliest
// DateTime, with ties keeping the first row in input order. Output preserves
// group first-appearance order and the input slice is never mutated.
func DedupVulnerabilitiesDeterministic(vulns []matrix.VulnInfo) []matrix.VulnInfo {
	type dedupKey struct {
		host    string
		finding string
	}
	groups := make(map[dedupKey]int, len(vulns))
	deduped := make([]matrix.VulnInfo, 0, len(vulns))
	for _, v := range vulns {
		key := dedupKey{portlessHost(v.TargetDomain), matrix.CanonicalFindingText(v.Finding)}
		if gi, ok := groups[key]; ok {
			if betterDedupSurvivor(v, deduped[gi]) {
				deduped[gi] = v
			}
			continue
		}
		groups[key] = len(deduped)
		deduped = append(deduped, v)
	}
	return deduped
}

// llmMergeOp is one merge instruction from the LLM dedup pass. Keep must be
// present explicitly; an omitted keep fails validation.
type llmMergeOp struct {
	Keep *int  `json:"keep"`
	Drop []int `json:"drop"`
}

// validateLLMMergeOps checks merge ops against the deduped rows: every index
// in range, keep present and never kept-and-dropped, no duplicate keeps, no
// row dropped twice. Within each declared group the survivor is chosen by the
// deterministic betterDedupSurvivor rule — the LLM only decides WHICH rows
// form a group, never which row is published, so a resolved row can never be
// evicted by the model. It returns the set of dropped indexes, or nil when
// the output is invalid (the caller then keeps the deterministic result
// unchanged).
func validateLLMMergeOps(ops []llmMergeOp, rows []matrix.VulnInfo) map[int]bool {
	if len(ops) == 0 {
		return nil
	}
	n := len(rows)
	kept := make(map[int]bool, len(ops))
	dropped := make(map[int]bool)
	for _, op := range ops {
		if op.Keep == nil || *op.Keep < 0 || *op.Keep >= n || kept[*op.Keep] || dropped[*op.Keep] {
			return nil
		}
		keep := *op.Keep
		kept[keep] = true
		best := keep
		for _, d := range op.Drop {
			if d < 0 || d >= n || d == keep || kept[d] || dropped[d] {
				return nil
			}
			if betterDedupSurvivor(rows[d], rows[best]) {
				best = d
			}
		}
		for _, d := range op.Drop {
			if d != best {
				dropped[d] = true
			}
		}
		if best != keep {
			dropped[keep] = true
		}
	}
	return dropped
}

// dedupVulnerabilities runs the deterministic dedup pass and, only when a
// model is available and more than one row remains, one LLM pass that may
// additionally merge logically identical (reworded) findings. Any Generate
// error, unparseable output, or rule violation keeps the deterministic result
// unchanged. The merge is display-level only: dropped rows are removed from
// the returned list and nothing is rewritten in the knowledge graph or
// database.
func dedupVulnerabilities(ctx context.Context, model fantasy.LanguageModel, vulns []matrix.VulnInfo) []matrix.VulnInfo {
	deduped := DedupVulnerabilitiesDeterministic(vulns)
	if model == nil || len(deduped) <= 1 {
		return deduped
	}

	var prompt strings.Builder
	prompt.WriteString("The following security findings were collected during a red team engagement. Some rows may be logically identical: the same underlying issue recorded more than once with different wording. Identify rows that are merely rewordings of the same issue.\n\n")
	prompt.WriteString("Respond with STRICT JSON only — a single array of merge operations, exactly this shape:\n")
	prompt.WriteString("[{\"keep\": <index of one row of the group>, \"drop\": [<indexes of the other rows describing the same issue>]}]\n\n")
	prompt.WriteString("Rules:\n")
	prompt.WriteString("- Merge only rows that are logically identical (pure rewordings of one issue). Do NOT merge distinct findings that merely look similar.\n")
	prompt.WriteString("- The surviving row is chosen deterministically by the system (resolved status first, then severity); \"keep\" only names the group.\n")
	prompt.WriteString("- Every \"drop\" index must appear in exactly one entry; a \"keep\" index must never appear in any \"drop\" list.\n")
	prompt.WriteString("- If nothing should be merged, respond with []\n\n")
	prompt.WriteString("Findings:\n")
	for i, v := range deduped {
		fmt.Fprintf(&prompt, "[%d] Target: %s | Status: %s | Severity: %s | Finding: %s\n", i, v.TargetDomain, v.Status, v.Severity, v.Finding)
	}

	resp, err := model.Generate(ctx, fantasy.Call{
		Prompt: []fantasy.Message{
			{Role: "system", Content: []fantasy.MessagePart{fantasy.TextPart{Text: "You deduplicate security findings. You reply with strict JSON only."}}},
			fantasy.NewUserMessage(prompt.String()),
		},
	})
	if err != nil {
		log.Debugf("LLM finding-merge pass failed; keeping deterministic dedup: %v", err)
		return deduped
	}
	respText := extractFantasyText(resp)
	var ops []llmMergeOp
	if err := json.Unmarshal([]byte(stripJSONFences(respText)), &ops); err != nil {
		log.Debugf("LLM finding-merge output is not valid JSON; keeping deterministic dedup: %v", err)
		return deduped
	}
	dropped := validateLLMMergeOps(ops, deduped)
	if dropped == nil {
		log.Debugf("LLM finding-merge output invalid; keeping deterministic dedup")
		return deduped
	}
	if len(dropped) == 0 {
		return deduped
	}
	merged := make([]matrix.VulnInfo, 0, len(deduped)-len(dropped))
	for i, v := range deduped {
		if !dropped[i] {
			merged = append(merged, v)
		}
	}
	log.Infof("LLM finding-merge pass removed %d duplicate row(s) from the report", len(dropped))
	return merged
}

// collectReportVulnerabilities loads the final vulnerability list for the
// report, collapsing duplicate rows (deterministic host+finding grouping,
// then an optional LLM pass for reworded duplicates). Query failures degrade
// to a placeholder summary line.
func collectReportVulnerabilities(ctx context.Context, model fantasy.LanguageModel) (string, []matrix.VulnInfo, []matrix.VulnInfo) {
	vulns, err := matrix.GetVulnerabilities()
	if err != nil {
		log.Warnf("Failed to query vulnerabilities: %v", err)
		return "Error retrieving vulnerabilities from database.", nil, nil
	}
	vulns = dedupVulnerabilities(ctx, model, vulns)
	vulnsListStr, informationalFindings := buildVulnerabilityReportInput(vulns)
	return vulnsListStr, informationalFindings, vulns
}

// narrativeMaxOutputTokens caps final-report generation so a degenerate
// model loop cannot produce an unbounded report.
const narrativeMaxOutputTokens = int64(8192)

// narrativeMaxBytes and the repetition thresholds define degenerate
// runaway-repetition output, treated as a failed generation.
const narrativeMaxBytes = 64 * 1024

// narrativeShingleWords is the sliding-window size of the word-sequence
// repetition check and narrativeShingleHits the number of occurrences of
// one window that make a narrative degenerate. The window slides one word
// at a time, so a phrase repeated N times yields ~N hits of its leading
// shingle; the threshold mirrors the repeated-line threshold so a line
// repeated four times stays acceptable.
const (
	narrativeShingleWords = 6
	narrativeShingleHits  = 5
)

// narrativeIsDegenerate reports whether s shows a repetition loop:
// longer than narrativeMaxBytes, any line of >= 60 chars appearing at
// least 5 times, or any 6-word sequence appearing at least 5 times
// (sliding window over the lowercased words — catches single-line
// synonym loops that never repeat a full line).
func narrativeIsDegenerate(s string) bool {
	if len(s) > narrativeMaxBytes {
		return true
	}
	counts := make(map[string]int)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 60 {
			continue
		}
		counts[line]++
		if counts[line] >= 5 {
			return true
		}
	}
	fields := strings.Fields(strings.ToLower(s))
	shingles := make(map[string]int, len(fields))
	for i := 0; i+narrativeShingleWords <= len(fields); i++ {
		key := strings.Join(fields[i:i+narrativeShingleWords], " ")
		shingles[key]++
		if shingles[key] >= narrativeShingleHits {
			return true
		}
	}
	return false
}

// stripJSONFences removes a markdown code fence wrapping a JSON payload
// (```json ... ``` or ``` ... ```), returning the inner text. Unfenced
// input is returned trimmed.
func stripJSONFences(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[i+1:])
	} else {
		s = ""
	}
	return strings.TrimSpace(strings.TrimSuffix(s, "```"))
}

// generateNarrativeReport asks the LLM for the executive narrative and returns
// the concatenated text, or "" when generation failed, the response was
// truncated at the token cap, or the model only produced degenerate
// (repetition-loop) output. Sampling is constrained and a failed first draft
// gets one retry with an anti-repetition instruction; a still-failed retry
// yields "" so the caller falls back to the deterministic report.
func generateNarrativeReport(ctx context.Context, model fantasy.LanguageModel, vulnsListStr string) string {
	if model == nil {
		return ""
	}
	log.Infof("Generating final executive report via LLM...")
	basePrompt := fmt.Sprintf("You are an expert security consultant. The red team engagement has concluded. Review the following confirmed vulnerabilities and informational findings. Write a comprehensive final executive summary and technical report. Your report should be formatted in markdown. Do NOT include any reproduction steps, commands, or code in the final report; focus on summarizing the scope, targets, and findings. Do not promote candidate or disproven findings into vulnerabilities. State every fact and finding exactly once: never repeat a sentence, paragraph, or section heading, and write the report structure exactly once.\n\n%s", vulnsListStr)
	maxTokens := narrativeMaxOutputTokens
	temp := 0.2
	freq := 0.3
	prompt := basePrompt
	for attempt := range 2 {
		if attempt > 0 {
			prompt = basePrompt + "\n\nYour previous draft repeated itself. Rewrite it with each fact stated exactly once, no repeated sentences or headings, and at most half the previous length."
		}
		resp, err := model.Generate(ctx, fantasy.Call{
			Prompt: []fantasy.Message{
				{Role: "system", Content: []fantasy.MessagePart{fantasy.TextPart{Text: "You write final executive security reports."}}},
				fantasy.NewUserMessage(prompt),
			},
			MaxOutputTokens:  &maxTokens,
			Temperature:      &temp,
			FrequencyPenalty: &freq,
		})
		if err != nil {
			log.Errorf("Failed to generate final report via LLM: %v", err)
			return ""
		}
		text := extractFantasyText(resp)
		if resp.FinishReason == fantasy.FinishReasonLength {
			log.Warnf("Narrative report attempt %d was truncated at the token cap (finish_reason=length); retrying", attempt)
			continue
		}
		if !narrativeIsDegenerate(text) {
			return text
		}
		log.Warnf("Narrative report attempt %d was degenerate (repetition loop); retrying", attempt)
	}
	return ""
}

// fantasyTextContents returns the TextContent parts of an LLM response in
// arrival order. The shared walk behind extractFantasyText's whole-response
// accumulation and buildAssistantMessage's per-part handling.
func fantasyTextContents(resp *fantasy.Response) []fantasy.TextContent {
	var out []fantasy.TextContent
	for _, c := range resp.Content {
		if tc, ok := c.(fantasy.TextContent); ok {
			out = append(out, tc)
		}
	}
	return out
}

func extractFantasyText(resp *fantasy.Response) string {
	var b strings.Builder
	for _, tc := range fantasyTextContents(resp) {
		b.WriteString(tc.Text)
	}
	return b.String()
}

// generateFinalReport produces the final executive report, appends the
// informational findings section and a redacted knowledge-graph dump, and
// writes it to fire_starter_report.md with owner-only permissions (0600) so
// engagement details stay private.
func generateFinalReport(ctx context.Context, env *agentEnv) string {
	vulnsListStr, informationalFindings, vulns := collectReportVulnerabilities(ctx, env.model)

	hasInformational := len(informationalFindings) > 0
	hasConfirmed := false
	for _, v := range vulns {
		if strings.ToLower(strings.TrimSpace(v.Status)) == matrix.VulnerabilityStatusConfirmed {
			hasConfirmed = true
			break
		}
	}

	var reportStr string
	if !hasInformational && !hasConfirmed {
		// Nothing to narrate: a long LLM generation over an empty register
		// only invites degenerate padding, so write the deterministic report
		// directly instead of calling the model.
		log.Infof("No confirmed or informational findings; writing deterministic report without LLM narrative")
		reportStr = "# Final Report\n\n**Engagement Completed.**\n\n" + buildConfirmedVulnerabilitiesSummary(vulns)
	} else {
		reportStr = generateNarrativeReport(ctx, env.model, vulnsListStr)
		if reportStr == "" {
			reportStr = "# Final Report\n\n**Engagement Completed (Failed to generate narrative report).**\n\n" + buildConfirmedVulnerabilitiesSummary(vulns)
		}
	}

	reportStr = appendInformationalFindings(reportStr, informationalFindings)

	if rawGraph, err := env.kg.ToRedactedJSON(""); err == nil {
		reportStr += "\n\n## Knowledge Graph Dump\n\n```json\n" + string(rawGraph) + "\n```\n"
	}

	reportPath := env.cfg.ReportPath
	var finalReport string
	if err := os.WriteFile(reportPath, []byte(reportStr), 0600); err != nil {
		log.Errorf("Failed to save report: %v", err)
		finalReport = fmt.Sprintf("Error saving report to %s: %v", reportPath, err)
	} else {
		log.Infof("Saved report to: %s", reportPath)
		finalReport = fmt.Sprintf("Report successfully saved to: %s", reportPath)
	}

	writeMachineReadableExports(vulns, filepath.Dir(env.cfg.ReportPath))

	if env.persistErrors > 0 {
		finalReport += fmt.Sprintf("\npersistence failures: %d\n", env.persistErrors)
	}

	return finalReport
}

// exportFinding is the machine-readable record shape of one resolved finding
// in fire_starter_findings.json. Like the markdown report, it carries
// unredacted evidence by design and is written owner-only.
type exportFinding struct {
	VulnID          string                `json:"vuln_id"`
	TargetDomain    string                `json:"target_domain"`
	Finding         string                `json:"finding"`
	Status          string                `json:"status"`
	Severity        string                `json:"severity"`
	CVSSVector      string                `json:"cvss_vector"`
	CVSSScore       float64               `json:"cvss_score"`
	AttackTechnique string                `json:"attack_technique"`
	Exploitable     string                `json:"exploitable"`
	DateTime        string                `json:"date_time"`
	PoC             matrix.ProofOfConcept `json:"poc"`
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
		PoC: matrix.ProofOfConcept{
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
// 2.1.0). The caller passes the already-deduped report list so the markdown
// narrative and the machine-readable exports always publish the same rows.
// FindingsJSONFilename and FindingsSARIFFilename name the machine-readable
// finding exports written next to the markdown report and read back by the
// server after a scan finishes.
const (
	FindingsJSONFilename  = "fire_starter_findings.json"
	FindingsSARIFFilename = "fire_starter_findings.sarif"
)

// Both are written owner-only into dir (the report's directory) and only when
// at least one resolved finding exists.
func writeMachineReadableExports(vulns []matrix.VulnInfo, dir string) {
	resolved := matrix.FilterResolvedVulnerabilities(vulns)
	if len(resolved) == 0 {
		return
	}

	if data, err := exportFindingsJSON(resolved); err != nil {
		log.Errorf("Failed to build fire_starter_findings.json: %v", err)
	} else if err := os.WriteFile(filepath.Join(dir, FindingsJSONFilename), data, 0600); err != nil {
		log.Errorf("Failed to save fire_starter_findings.json: %v", err)
	} else {
		log.Infof("Saved findings export to: %s", filepath.Join(dir, FindingsJSONFilename))
	}

	if data, err := exportFindingsSARIF(resolved); err != nil {
		log.Errorf("Failed to build fire_starter_findings.sarif: %v", err)
	} else if err := os.WriteFile(filepath.Join(dir, FindingsSARIFFilename), data, 0600); err != nil {
		log.Errorf("Failed to save fire_starter_findings.sarif: %v", err)
	} else {
		log.Infof("Saved SARIF export to: %s", filepath.Join(dir, FindingsSARIFFilename))
	}
}
