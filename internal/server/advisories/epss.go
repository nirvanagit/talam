package advisories

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// EPSSScore is how likely a vulnerability is to be attacked, as FIRST's
// Exploit Prediction Scoring System estimates it.
type EPSSScore struct {
	// Score is the estimated probability, from 0 to 1, that someone somewhere
	// tries to use it in the next 30 days. It says nothing about one cluster.
	Score float64 `json:"score"`
	// Percentile is the share of all scored CVEs with this score or less.
	Percentile float64 `json:"percentile"`
}

const (
	maxEPSSBytes = 32 << 20  // compressed
	maxEPSSText  = 256 << 20 // not
)

// parseEPSS reads the scores of the CVEs that want holds. The file has a
// row for every published CVE, so the rest isn't kept. date is the day the
// scores were made.
func parseEPSS(raw []byte, want map[string]bool) (scores map[string]EPSSScore, date string, _ error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, "", err
	}
	limited := &io.LimitedReader{R: zr, N: maxEPSSText}
	sc := bufio.NewScanner(limited)
	scores = map[string]EPSSScore{}
	rows := 0
	header := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
		case strings.HasPrefix(line, "#"):
			// #model_version:v2025.03.14,score_date:2026-12-29T12:55:00Z
			if _, d, ok := strings.Cut(line, "score_date:"); ok {
				date = dateRE.FindString(d)
			}
		case !header:
			if line != "cve,epss,percentile" {
				return nil, "", errors.New("the columns aren't cve, epss and percentile")
			}
			header = true
		default:
			f := strings.Split(line, ",")
			if len(f) != 3 {
				return nil, "", fmt.Errorf("row %d doesn't have 3 columns", rows+1)
			}
			rows++
			if !want[f[0]] {
				continue
			}
			s, err1 := strconv.ParseFloat(f[1], 64)
			p, err2 := strconv.ParseFloat(f[2], 64)
			if err1 != nil || err2 != nil || !(s >= 0 && s <= 1) || !(p >= 0 && p <= 1) {
				return nil, "", fmt.Errorf("the score of %s isn't between 0 and 1", f[0])
			}
			scores[f[0]] = EPSSScore{s, p}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, "", err // also a file that was cut off
	}
	if limited.N <= 0 {
		return nil, "", fmt.Errorf("the file is over %d bytes", maxEPSSText)
	}
	if rows == 0 {
		return nil, "", errors.New("the list is empty")
	}
	return scores, date, nil
}

// Likeliest returns the CVE with the highest score, "" if none has one.
func (st State) Likeliest(cves []string) (cve string, score EPSSScore) {
	for _, c := range cves {
		if s, ok := st.EPSS[c]; ok && (cve == "" || s.Score > score.Score) {
			cve, score = c, s
		}
	}
	return cve, score
}
