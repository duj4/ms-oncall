package migrate

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Late-bound text lookups survive DROP RESTRICT. Deparse stored expressions
// without running them. Filter for possible names or escape sequences here,
// then inspect individual tokens without logging definitions or arguments.
const retirementExpressions = `
WITH toast AS (
 SELECT reltoastrelid AS oid FROM pg_catalog.pg_class
 WHERE oid IN (to_regclass('public.switchover_state'),to_regclass('public.switchover_log'))
 AND reltoastrelid<>0
), definitions(kind, body) AS (
 -- 16384 is FirstNormalObjectId. Skip built-in rules and routines.
 SELECT 'view or rule', pg_get_ruledef(oid) FROM pg_catalog.pg_rewrite WHERE ev_class>=16384
 UNION ALL SELECT 'column default or generation', pg_get_expr(adbin,adrelid) FROM pg_catalog.pg_attrdef
 UNION ALL SELECT 'check constraint', pg_get_expr(conbin,conrelid) FROM pg_catalog.pg_constraint WHERE conbin IS NOT NULL
 UNION ALL SELECT 'domain default', pg_get_expr(typdefaultbin,0) FROM pg_catalog.pg_type WHERE typdefaultbin IS NOT NULL
 UNION ALL SELECT 'index expression', pg_get_expr(indexprs,indrelid) FROM pg_catalog.pg_index WHERE indexprs IS NOT NULL
 UNION ALL SELECT 'index predicate', pg_get_expr(indpred,indrelid) FROM pg_catalog.pg_index WHERE indpred IS NOT NULL
 UNION ALL SELECT 'trigger condition or argument', pg_get_triggerdef(oid) FROM pg_catalog.pg_trigger WHERE tgqual IS NOT NULL OR tgnargs>0
 UNION ALL SELECT 'policy', pg_get_expr(polqual,polrelid) FROM pg_catalog.pg_policy
 UNION ALL SELECT 'policy', pg_get_expr(polwithcheck,polrelid) FROM pg_catalog.pg_policy
 UNION ALL SELECT 'partition key', pg_get_partkeydef(partrelid) FROM pg_catalog.pg_partitioned_table WHERE partexprs IS NOT NULL
 UNION ALL SELECT 'statistics', pg_get_statisticsobjdef(oid) FROM pg_catalog.pg_statistic_ext WHERE stxexprs IS NOT NULL
 UNION ALL SELECT 'publication filter', pg_get_expr(prqual,prrelid) FROM pg_catalog.pg_publication_rel WHERE prqual IS NOT NULL
 UNION ALL SELECT 'routine arguments', pg_get_function_arguments(oid) FROM pg_catalog.pg_proc WHERE proargdefaults IS NOT NULL
 UNION ALL SELECT 'SQL routine', pg_get_function_sqlbody(oid) FROM pg_catalog.pg_proc WHERE prosqlbody IS NOT NULL
 UNION ALL SELECT 'routine source', prosrc FROM pg_catalog.pg_proc
   -- The historical process_change body is verified separately.
   WHERE oid>=16384 AND NOT ($1::integer BETWEEN 152 AND 180
     AND oid IS NOT DISTINCT FROM to_regprocedure('public.process_change()'))
)
SELECT kind, body, ARRAY(SELECT relname::text FROM pg_catalog.pg_class
 WHERE oid IN (SELECT oid FROM toast UNION ALL SELECT indexrelid FROM pg_catalog.pg_index WHERE indrelid IN (SELECT oid FROM toast)))
FROM definitions WHERE body ILIKE '%switchover%' OR body ILIKE '%pg_toast%'
 OR strpos(body,chr(92))>0 OR body ILIKE '%u&%'
 OR (kind='routine source' AND body ~ $re$'[ \t]*(--[^\r\n]*)?[\r\n]$re$)`

func checkRetirementExpressions(ctx context.Context, conn *pgx.Conn, pos int) error {
	rows, err := conn.Query(ctx, retirementExpressions, pos)
	if err != nil {
		return fmt.Errorf("inspect stored expressions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, body string
		var toast []string
		if err := rows.Scan(&kind, &body, &toast); err != nil {
			return fmt.Errorf("read stored expression: %w", err)
		}
		if retirementReference(body, kind == "routine source", toast, true) {
			return fmt.Errorf("%w: possible legacy object reference in %s", ErrSchemaMismatch, kind)
		}
	}
	return rows.Err()
}

// Only routine source has unresolved identifiers. Parsed expressions
// already have pg_depend edges for those. In both forms a complete name
// passed as text is suspect even through an unknown wrapper. Constructed
// names and external SQL still require an operator inventory.
func retirementReference(body string, source bool, toast []string, outer bool) bool {
	sql := retirementSQL(body)
	var prev, schema string
	for sql != "" {
		word, literal := sql.next()
		if literal {
			if retirementLiteral(word, toast) {
				return true
			}
			// Preserve the source check for a fixed EXECUTE command. Do
			// not follow nested or computed SQL.
			if outer && source && prev == "execute" && retirementReference(word, true, toast, false) {
				return true
			}
		} else if source && retirementName(schema, word, toast) {
			return true
		}
		schema = ""
		if word == "." {
			schema = prev
		}
		prev = word
	}
	return false
}

func retirementName(schema, name string, toast []string) bool {
	switch name {
	case "switchover_log", "switchover_state", "switchover_log_pkey", "switchover_state_pkey",
		"_switchover_log", "_switchover_state", "enum_switchover_state", "_enum_switchover_state":
		return schema == "" || schema == "public"
	}
	return (schema == "" || schema == "pg_toast") && slices.Contains(toast, name)
}

func retirementLiteral(value string, toast []string) bool {
	// Array casts and pg_get_object_address can store names as elements.
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "{") || strings.HasPrefix(value, "[") {
		for _, element := range retirementElement.FindAllString(value, -1) {
			// Only remove the outer pair. An escaped quote immediately
			// inside it can close a quoted SQL identifier.
			if element[0] == '"' {
				element = element[1 : len(element)-1]
			}
			if retirementType(retirementArrayEscape.ReplaceAllString(element, "$1"), toast) {
				return true
			}
		}
		return false
	}
	return retirementType(value, toast)
}

func retirementType(value string, toast []string) bool {
	sql := retirementSQL(value)
	var schema string
	word, _ := sql.next()
	for i := 0; i < 2; i++ {
		if !strings.HasPrefix(string(sql), ".") {
			break
		}
		sql = sql[1:]
		schema = word
		word, _ = sql.next()
	}
	if !retirementName(schema, word, toast) {
		return false
	}
	// A regtype name may include ARRAY, dimensions and comments.
	if len(sql) > 0 {
		tok, _ := sql.next()
		return tok == "[" || (tok == "array" && (sql == "" || sql[0] == '['))
	}
	return true
}

// Recognize PostgreSQL quoting only at token boundaries. Never interpret
// backslashes in an ordinary string (for example a regular expression).
type retirementSQL string

var (
	retirementToken = regexp.MustCompile(`(?is)^(?:` +
		`e'(?:\\.|''|[^'\\])*'|(?:u&)?(?:'(?:''|[^'])*'|"(?:""|[^"])*")|` +
		`\$(?:[[:alpha:]_][[:alnum:]_]*)?\$|[[:alnum:]_\x80-\x{10ffff}][[:alnum:]_$\x80-\x{10ffff}]*|.)`)
	retirementElement     = regexp.MustCompile(`(?s)"(?:\\.|[^"\\])*"|(?:\\.|[^{}",\\])+`)
	retirementArrayEscape = regexp.MustCompile(`(?s)\\(.)`)
	retirementUnicode     = regexp.MustCompile(`\\(?:\+[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|\\)`)
	retirementEscape      = regexp.MustCompile(`(?s)\\(?:[0-7]{1,3}|x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)`)
)

func (s *retirementSQL) skip() {
	for {
		rest := strings.TrimLeft(string(*s), " \t\r\n\v\f")
		*s = retirementSQL(rest)
		switch {
		case strings.HasPrefix(rest, "--"):
			i := strings.IndexAny(rest, "\r\n")
			if i < 0 {
				*s = ""
				return
			}
			*s = (*s)[i:]
		case strings.HasPrefix(rest, "/*"):
			*s = (*s)[2:]
			for depth := 1; depth > 0 && len(*s) > 0; {
				switch {
				case strings.HasPrefix(string(*s), "/*"):
					depth++
					*s = (*s)[2:]
				case strings.HasPrefix(string(*s), "*/"):
					depth--
					*s = (*s)[2:]
				default:
					*s = (*s)[1:]
				}
			}
		default:
			return
		}
	}
}

func (s *retirementSQL) next() (string, bool) {
	s.skip()
	t := retirementToken.FindString(string(*s))
	*s = (*s)[len(t):]
	if len(t) > 1 && t[0] == '$' {
		body, rest, ok := strings.Cut(string(*s), t)
		if ok {
			*s = retirementSQL(rest)
			return body, true
		}
	}
	// A newline between adjacent PostgreSQL strings continues one token.
	var joined strings.Builder
	for {
		before := *s
		s.skip()
		if !strings.HasSuffix(t, "'") || !strings.HasPrefix(string(*s), "'") ||
			!strings.ContainsAny(string(before[:len(before)-len(*s)]), "\r\n") {
			break
		}
		joined.WriteString(t[:len(t)-1])
		t = retirementToken.FindString(string(*s))
		*s = (*s)[len(t):]
		t = t[1:]
	}
	if joined.Len() > 0 {
		t = joined.String() + t
	}
	switch {
	case strings.HasPrefix(t, "U&") || strings.HasPrefix(t, "u&"):
		esc := `\`
		if len(*s) >= 7 && strings.EqualFold(string((*s)[:7]), "uescape") {
			*s = (*s)[7:]
			s.skip()
			if len(*s) >= 3 {
				esc = string((*s)[1:2])
				*s = (*s)[3:]
				s.skip()
			}
		}
		t = strings.ReplaceAll(t[2:], esc, `\`)
		t = retirementUnicode.ReplaceAllStringFunc(t, func(v string) string {
			return retirementRune(strings.TrimPrefix(v[1:], "+"), 16)
		})
	case strings.HasPrefix(t, "E'") || strings.HasPrefix(t, "e'"):
		t = retirementEscape.ReplaceAllStringFunc(t[1:], func(v string) string {
			switch v[1] {
			case 't', 'r', 'n', 'f':
				return " "
			}
			if v[1] >= '0' && v[1] <= '7' {
				return retirementRune(v[1:], 8)
			}
			if len(v) > 2 {
				return retirementRune(v[2:], 16)
			}
			return v[1:]
		})
	}
	if len(t) >= 2 && (t[0] == '\'' || t[0] == '"') {
		q := t[:1]
		return strings.ReplaceAll(t[1:len(t)-1], q+q, q), q == "'"
	}
	return strings.ToLower(t), false
}

func retirementRune(digits string, base int) string {
	n, err := strconv.ParseInt(digits, base, 32)
	if err != nil {
		return digits
	}
	return string(rune(n))
}
