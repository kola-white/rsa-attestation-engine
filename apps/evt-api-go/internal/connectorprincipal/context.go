// Package connectorprincipal carries only a trusted, request-local authorization
// check into the shared transaction. It is never serialized or a tool argument.
package connectorprincipal

import "context"

type key struct{}
type principal struct {
	tenant string
	check  func(context.Context) bool
}

func WithCheck(ctx context.Context, tenant string, check func(context.Context) bool) context.Context {
	return context.WithValue(ctx, key{}, principal{tenant, check})
}
func Check(ctx context.Context, tenant string) bool {
	p, ok := ctx.Value(key{}).(principal)
	return ok && p.tenant == tenant && p.check != nil && p.check(ctx)
}
