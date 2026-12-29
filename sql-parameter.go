package verdict

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"useverdict.dev/go/verdict/internal/engine"
	"useverdict.dev/go/verdict/internal/language"
	"useverdict.dev/go/verdict/internal/pg"
	"useverdict.dev/go/verdict/internal/values"
)

// SQLParameter represents an input whose value is provided by the SQL caller.
type SQLParameter = values.Parameter

// Param creates a typed bind for SQL compilation. With no token, the compiler
// assigns a positional placeholder ($N for PostgreSQL, ?N for SQLite).
// Explicit tokens accept $N, @name, :name, sqlc.arg(name), or sqlc.narg(name)
// (with an optional ::type cast) for PostgreSQL, and ?N, @name, or :name for
// SQLite.
func Param(qualifier string, token ...string) (SQLParameter, error) {
	if err := values.Identifier(qualifier); err != nil || qualifier == "any" || qualifier == "primitive" {
		return SQLParameter{}, engine.Invalid("invalid-parameter", "SQL parameter requires a concrete type qualifier")
	}
	if len(token) > 1 {
		return SQLParameter{}, engine.Invalid("invalid-parameter", "SQL parameter requires at most one placeholder token")
	}
	if len(token) == 0 {
		return values.NewParameter(qualifier, ""), nil
	}
	if err := validateSQLPlaceholder(token[0], ""); err != nil {
		return SQLParameter{}, engine.Invalid("invalid-parameter", "%v", err)
	}
	return values.NewParameter(qualifier, token[0]), nil
}

// Param can be constructed before the caller selects a database. Check the
// dialect again when the parameter is used in a statement.
func validateSQLPlaceholder(token, database string) error {
	if strings.HasPrefix(token, "?") && database != "postgres" {
		if err := pg.ValidatePlaceholder("$" + token[1:]); err == nil && !strings.Contains(token, "::") {
			return nil
		}
		return fmt.Errorf("invalid SQLite placeholder %q", token)
	}
	if database == "sqlite" && (!(strings.HasPrefix(token, "@") || strings.HasPrefix(token, ":")) || strings.Contains(token, "::")) {
		return fmt.Errorf("invalid SQLite placeholder %q", token)
	}
	return pg.ValidatePlaceholder(token)
}

// WithSQLRuntimeParameters binds policy runtime names symbolically in
// SQLCompiler.Compile. A name supplied here takes its type from the policy
// declaration and must not also be supplied with WithRuntimeBindings.
func WithSQLRuntimeParameters(parameters map[string]string) CallOption {
	return optionFunc(func(o *options) { o.sqlRuntime = maps.Clone(parameters) })
}

func (c *preparedProgram) parameterize(request *pg.Request, runtime map[string]string) (map[string]string, error) {
	mapping := make(map[string]string)
	request.Query.Terms = slices.Clone(request.Query.Terms)
	for i, term := range request.Query.Terms {
		if parameter, ok := term.(SQLParameter); ok {
			if parameter.Qualifier() == "" {
				return nil, engine.Invalid("invalid-parameter", "uninitialized SQL parameter")
			}
			request.Query.Terms[i] = values.Sample(language.Tag(parameter.Qualifier()))
			request.Parameterized = append(request.Parameterized, i)
			mapping["query:"+strconv.Itoa(i)] = parameter.Placeholder()
		}
	}
	if len(runtime) != 0 && request.Runtime == nil {
		request.Runtime = make(map[string]GroundTerm)
	}
	for _, name := range slices.Sorted(maps.Keys(runtime)) {
		token := runtime[name]
		tag := c.runtimeTypes[name]
		if tag == "" {
			return nil, engine.Invalid("invalid-parameter", "undeclared runtime parameter %q", name)
		}
		if _, bound := request.Runtime[name]; bound {
			return nil, engine.Invalid("invalid-parameter", "runtime parameter %q also has a bound value", name)
		}
		request.Runtime[name] = values.Sample(tag)
		mapping["runtime:"+name] = token
	}
	for _, key := range slices.Sorted(maps.Keys(mapping)) {
		token := mapping[key]
		if token != "" {
			if err := validateSQLPlaceholder(token, c.database); err != nil {
				return nil, engine.Invalid("invalid-parameter", "%v", err)
			}
		}
	}
	return mapping, nil
}

// applySQLParameters keeps values, origins, and placeholders in the same order.
// Nil entries for symbolic binds are left for the caller to supply.
func (c *preparedProgram) applySQLParameters(sql string, parameters []any, origins []string, start int, mapping map[string]string) (string, []string, int, error) {
	explicit := make(map[string]string)
	for origin, token := range mapping {
		if token != "" {
			explicit[origin] = token
		}
	}
	sql, placeholders, next, err := c.compiler.Placeholders(sql, origins, start, explicit)
	if err != nil {
		return "", nil, 0, engine.Invalid("invalid-parameter", "%v", err)
	}
	for i, origin := range origins {
		if _, symbolic := mapping[origin]; symbolic {
			parameters[i] = nil
		}
	}
	return sql, placeholders, next, nil
}
