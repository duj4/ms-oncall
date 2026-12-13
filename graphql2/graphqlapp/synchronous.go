package graphqlapp

import (
	"slices"
	"strings"

	"github.com/99designs/gqlgen/graphql"
	"github.com/vektah/gqlparser/v2/ast"
)

// The HTTP transports consume one response. gqlgen otherwise schedules
// deferred fields on independent goroutines that send to an unread channel,
// even for a mutation. Resolve those selections in the single response.
// Keep the validated, potentially shared APQ/query cache document immutable.
func synchronousSelections(op *graphql.OperationContext) {
	if !strings.Contains(op.RawQuery, "defer") {
		return
	}
	doc := *op.Doc
	doc.Fragments = slices.Clone(doc.Fragments)
	for i, f := range doc.Fragments {
		clone := *f
		doc.Fragments[i] = &clone
	}

	var copySet func(ast.SelectionSet) ast.SelectionSet
	copySet = func(set ast.SelectionSet) ast.SelectionSet {
		next := slices.Clone(set)
		for i, item := range set {
			switch v := item.(type) {
			case *ast.Field:
				field := *v
				field.SelectionSet = copySet(v.SelectionSet)
				next[i] = &field
			case *ast.InlineFragment:
				inline := *v
				inline.Directives = synchronousDirectives(v.Directives)
				inline.SelectionSet = copySet(v.SelectionSet)
				next[i] = &inline
			case *ast.FragmentSpread:
				spread := *v
				spread.Directives = synchronousDirectives(v.Directives)
				spread.Definition = doc.Fragments.ForName(v.Name)
				next[i] = &spread
			}
		}
		return next
	}
	for _, f := range doc.Fragments {
		f.SelectionSet = copySet(f.SelectionSet)
	}
	doc.Operations = slices.Clone(doc.Operations)
	for i, operation := range doc.Operations {
		if operation == op.Operation {
			clone := *operation
			clone.SelectionSet = copySet(operation.SelectionSet)
			doc.Operations[i] = &clone
			op.Operation = &clone
			break
		}
	}
	op.Doc = &doc
}

func synchronousDirectives(d ast.DirectiveList) ast.DirectiveList {
	return slices.DeleteFunc(slices.Clone(d), func(v *ast.Directive) bool {
		return v.Name == "defer"
	})
}
