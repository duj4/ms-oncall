package migrate

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

type migration struct {
	ID, Name string
	Up       sqlSection
	// Historical metadata only. Sections have no execution methods.
	Down sqlSection
}
type sqlSection struct {
	statements []string
	disableTx  bool
}

func parseMigrations(history *canonicalHistory) ([]migration, error) {
	migrations := make([]migration, len(history.entries))
	for i, entry := range history.entries {
		data, err := readMigration(entry.ID)
		if err != nil {
			return nil, err
		}
		m := &migrations[i]
		m.ID, m.Name = entry.ID, entry.Name
		if err := m.parse(bytes.NewReader(data)); err != nil {
			return nil, fmt.Errorf("parse migration %q: %w", entry.ID, err)
		}
	}
	return migrations, nil
}

// Parse the complete file before planning. The only Scanner bound is on
// individual lines, never on statements or dollar-quoted function bodies.
func (m *migration) parse(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, 8<<20)
	var body strings.Builder
	for scanner.Scan() {
		body.Write(scanner.Bytes())
		body.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	sql := body.String()
	if !utf8.ValidString(sql) || strings.ContainsRune(sql, 0) {
		return fmt.Errorf("invalid SQL encoding")
	}
	var section *sqlSection
	var start, upStart int
	var code, hasUp bool
	flush := func(end int) {
		if section != nil && strings.TrimSpace(sql[start:end]) != "" {
			section.statements = append(section.statements, sql[start:end])
		}
		if code && section == &m.Up {
			hasUp = true
		}
		code = false
		start = end + 1
	}
	for i := 0; i < len(sql); {
		rest := sql[i:]
		switch {
		case strings.HasPrefix(rest, "--"):
			end := i + strings.IndexByte(rest, '\n')
			line := strings.TrimSpace(sql[i:end])
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line[2:])), "+migrate") && line != "-- +migrate StatementBegin" && line != "-- +migrate StatementEnd" {
				if i != 0 && sql[i-1] != '\n' {
					return fmt.Errorf("misplaced migration marker")
				}
				flush(i)
				switch line {
				case "-- +migrate Up", "-- +migrate Up notransaction":
					if section != nil {
						return fmt.Errorf("duplicate Up")
					}
					section = &m.Up
					upStart = end + 1
				case "-- +migrate Down", "-- +migrate Down notransaction":
					if section != &m.Up {
						return fmt.Errorf("unexpected Down")
					}
					if err := m.preserveBatches(sql[upStart:i]); err != nil {
						return err
					}
					section = &m.Down
				default:
					return fmt.Errorf("invalid migration marker")
				}
				section.disableTx = strings.HasSuffix(line, " notransaction")
				start = end + 1
			} else if !code && sql[end-1] == ';' {
				// Preserve historical standalone commented-out statements.
				flush(end - 1)
			}
			i = end + 1
		case strings.HasPrefix(rest, "/*"):
			depth := 1
			i += 2
			for depth > 0 && i < len(sql) {
				switch {
				case strings.HasPrefix(sql[i:], "/*"):
					depth++
					i += 2
				case strings.HasPrefix(sql[i:], "*/"):
					depth--
					i += 2
				default:
					i++
				}
			}
			if depth != 0 {
				return fmt.Errorf("unterminated comment")
			}
		case strings.ContainsRune(" \t\r\n\f", rune(sql[i])):
			i++
		case section == nil:
			return fmt.Errorf("SQL before Up")
		case sql[i] == ';':
			flush(i)
			i++
		case sql[i] == '\'' || sql[i] == '"':
			code = true
			quote := sql[i]
			escape := quote == '\'' && i > 0 && (sql[i-1] == 'E' || sql[i-1] == 'e') && (i == 1 || !identByte(sql[i-2]))
			i++
			for {
				if i >= len(sql) {
					return fmt.Errorf("unterminated quote")
				}
				if escape && sql[i] == '\\' {
					i += 2
					continue
				}
				i++
				if sql[i-1] != quote {
					continue
				}
				if i == len(sql) || sql[i] != quote {
					break
				}
				i++
			}
		case sql[i] == '$' && (i == 0 || !identByte(sql[i-1])):
			code = true
			tag := dollarTag.FindString(rest)
			if tag == "" {
				i++
				continue
			}
			i += len(tag)
			end := strings.Index(sql[i:], tag)
			if end < 0 {
				return fmt.Errorf("unterminated dollar quote")
			}
			i += end + len(tag)
		default:
			code = true
			i++
		}
	}
	flush(len(sql))
	if !hasUp {
		return fmt.Errorf("missing Up SQL")
	}
	return nil
}

var dollarTag = regexp.MustCompile(`^\$(?:[a-zA-Z_\x80-\x{10ffff}][a-zA-Z_0-9\x80-\x{10ffff}]*)?\$`)

func identByte(b byte) bool {
	return b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b >= 128
}

// Two immutable transactional files were historically submitted to PostgreSQL
// in multi-statement batches. Preserve the exact wire commands, including their
// final semicolons and whitespace, after lexing and checking the entire file.
func (m *migration) preserveBatches(up string) error {
	switch m.ID {
	case "20170817102712-atomic-escalation-policies.sql":
		m.Up.statements = []string{up}
	case "20261118123944-schedule-json-update-audit-v1.sql":
		if len(m.Up.statements) < 3 {
			return fmt.Errorf("missing historical batch")
		}
		first := m.Up.statements[:2]
		m.Up.statements = append(first, up[len(first[0])+len(first[1])+2:])
	}
	return nil
}
