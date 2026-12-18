package migratecli

import (
	"flag"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/target/goalert/migrate"
)

// CheckValue runs on each assignment, before a later flag can mask it.
// Both flag and pflag accept a following option as a required string value.
// Match option names, never substrings of passwords, filenames or URLs.
func CheckValue(name, value string, known func(string) bool) error {
	option, _, _ := strings.Cut(value, "=")
	switch option {
	case "--down", "-down", "--up", "-up", "--":
		return ErrInvalidInput
	}
	if strings.HasPrefix(option, "-") && known(option) {
		return ErrInvalidInput
	}
	switch name {
	case "f", "l", "export-dir":
		if value == "" || strings.IndexByte(value, 0) >= 0 {
			return ErrInvalidInput
		}
	case "db-url", "admin-db-url", "admin-id":
		// A positional migration command is not an address or an admin ID.
		switch value {
		case "down", "up", "migrate":
			return ErrInvalidInput
		}
		// resetdb accepts a positional migration name. Losing it to a
		// missing value would silently change the target to the tail.
		if name == "admin-id" {
			if _, err := uuid.Parse(value); err != nil {
				return ErrInvalidInput
			}
			return nil
		}
		address := strings.TrimSpace(value)
		if address == "" || strings.HasPrefix(address, "-") || slices.Contains(migrate.Names(), address) {
			return ErrInvalidInput
		}
	}
	return nil
}

// ExecutionMode preserves the first explicit choice for a flag that
// changes what runs. Both flag and pflag accept equivalent bool spellings.
type ExecutionMode struct {
	flag.Value
	seen, choice bool
}

func (*ExecutionMode) IsBoolFlag() bool { return true }
func (*ExecutionMode) Type() string     { return "bool" }

func (m *ExecutionMode) String() string {
	if m.Value == nil {
		return "false"
	}
	return m.Value.String()
}

func (m *ExecutionMode) Set(value string) error {
	b, err := strconv.ParseBool(value)
	if err != nil || m.seen && m.choice != b {
		return ErrInvalidInput
	}
	if m.Value != nil {
		if err := m.Value.Set(value); err != nil {
			return err
		}
	}
	m.seen, m.choice = true, b
	return nil
}

// ParseToolFlags validates the standard-library flags of migration tools.
// Discard parser diagnostics, which may echo a supplied value. Help is
// printed only on an explicit request.
func ParseToolFlags(fs *flag.FlagSet, args []string) error {
	if err := CheckDatabaseOptions(args); err != nil {
		return err
	}
	known := func(option string) bool {
		name := strings.TrimPrefix(strings.TrimPrefix(option, "-"), "-")
		return name == "h" || name == "help" || fs.Lookup(name) != nil
	}
	fs.VisitAll(func(f *flag.Flag) {
		switch f.Name {
		case "check", "no-migrate", "skip-drop", "with-rand-data":
			f.Value = &ExecutionMode{Value: f.Value}
			return
		}
		if getter, ok := f.Value.(flag.Getter); ok {
			if _, ok := getter.Get().(string); ok {
				f.Value = toolString{Value: f.Value, check: func(value string) error {
					return CheckValue(f.Name, value, known)
				}}
			}
		}
	})

	out := fs.Output()
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	fs.SetOutput(out)
	switch {
	case err == flag.ErrHelp:
		fs.Usage()
		return err
	case err != nil:
		return ErrInvalidInput
	}
	return nil
}

type toolString struct {
	flag.Value
	check func(string) error
}

// PrintDefaults also calls String on the zero value.
func (s toolString) String() string {
	if s.Value == nil {
		return ""
	}
	return s.Value.String()
}

func (s toolString) Set(value string) error {
	if err := s.check(value); err != nil {
		return err
	}
	return s.Value.Set(value)
}
