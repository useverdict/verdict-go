package main

import (
	"encoding/json"
	"fmt"
	"io"

	"useverdict.dev/go/verdict"
)

type frontendRequest struct {
	ID, Op, PolicyVd string
	verdict.DescribeOptions
}

type frontendResponse struct {
	ID           string               `json:"id"`
	OK           bool                 `json:"ok"`
	Accepted     bool                 `json:"accepted"`
	ErrorMessage string               `json:"errorMessage,omitempty"`
	Describe     *verdict.Description `json:"describe,omitempty"`
}

// serveFrontend handles independent requests without opening database connections.
func serveFrontend(in io.Reader, out io.Writer) error {
	decoder := json.NewDecoder(in)
	encoder := json.NewEncoder(out)
	for {
		var req frontendRequest
		if err := decoder.Decode(&req); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		result, err := req.describe()
		response := frontendResponse{ID: req.ID, OK: true, Accepted: err == nil, Describe: result}
		if err != nil {
			response.ErrorMessage = err.Error()
		}
		if err := encoder.Encode(response); err != nil {
			return err
		}
	}
}

func (req frontendRequest) describe() (*verdict.Description, error) {
	if req.Op != "frontend" {
		return nil, fmt.Errorf("expected frontend operation")
	}
	return verdict.Describe(req.PolicyVd, req.DescribeOptions)
}
