package graphqlapp

import (
	"github.com/99designs/gqlgen/graphql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
	"sync"
	"testing"
)

func TestDeferredSelectionsDoNotMutateCache(t *testing.T) {
	const query = `query Me { user { ...F @defer } } fragment F on User { ... @include(if:true) @defer { name } }`
	doc, err := parser.ParseQuery(&ast.Source{Input: query})
	require.NoError(t, err)
	spread := func(d *ast.QueryDocument) *ast.FragmentSpread {
		return d.Operations[0].SelectionSet[0].(*ast.Field).SelectionSet[0].(*ast.FragmentSpread)
	}
	inline := func(d *ast.QueryDocument) *ast.InlineFragment {
		return d.Fragments[0].SelectionSet[0].(*ast.InlineFragment)
	}
	spread(doc).Definition = doc.Fragments[0]
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			op := &graphql.OperationContext{RawQuery: query, Doc: doc, Operation: doc.Operations[0]}
			synchronousSelections(op)
			assert.Same(t, op.Operation, op.Doc.Operations[0])
			assert.NotSame(t, doc, op.Doc)
			assert.Same(t, op.Doc.Fragments[0], spread(op.Doc).Definition)
			assert.Nil(t, spread(op.Doc).Directives.ForName("defer"))
			assert.Nil(t, inline(op.Doc).Directives.ForName("defer"))
			assert.NotNil(t, inline(op.Doc).Directives.ForName("include"))
		})
	}
	wg.Wait()
	require.NotNil(t, spread(doc).Directives.ForName("defer"))
	require.NotNil(t, inline(doc).Directives.ForName("defer"))
}
