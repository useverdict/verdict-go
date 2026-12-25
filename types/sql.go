package types

// SQLFragment contains PostgreSQL SQL and ordered bind values for composition.
type SQLFragment struct {
	SQL              string   `json:"sql"`
	Parameters       []any    `json:"parameters"`
	ParameterOrigins []string `json:"parameterOrigins"`
	StartParameter   int      `json:"startParameter"`
	NextParameter    int      `json:"nextParameter"`
	PhysicalType     string   `json:"physicalType"`
	Dialect          string   `json:"dialect"`
	Column           string   `json:"column,omitempty"`
	// ParameterPlaceholders gives the SQL token for each symbolic or bound slot.
	ParameterPlaceholders []string `json:"parameterPlaceholders,omitempty"`
}
