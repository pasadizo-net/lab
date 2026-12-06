package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/urfave/cli/v3"

	"github.com/pasadizo-net/lab/internal/domain/report"
)

var errCompareArgs = errors.New("compare needs two run.json files: the earlier run, then the later one")

func compareCommand() *cli.Command {
	return &cli.Command{
		Name:      "compare",
		Usage:     "compare two runs and show what got better or worse",
		ArgsUsage: "<before/run.json> <after/run.json>",
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "fail", Usage: "exit with code 2 when anything got worse"},
		},
		Action: func(_ context.Context, c *cli.Command) error {
			if c.Args().Len() != 2 { //nolint:mnd // before and after
				return errCompareArgs
			}

			before, err := readRun(c.Args().Get(0))
			if err != nil {
				return err
			}

			after, err := readRun(c.Args().Get(1))
			if err != nil {
				return err
			}

			cmp := report.Compare(before, after)
			_, _ = fmt.Fprint(c.Root().Writer, cmp.Markdown())

			if c.Bool("fail") && cmp.Regressions() > 0 {
				return cli.Exit("", 2) //nolint:mnd // the documented code for a regression
			}

			return nil
		},
	}
}

func readRun(path string) (report.Run, error) {
	var r report.Run

	b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return r, fmt.Errorf("compare: %w", err)
	}

	err = json.Unmarshal(b, &r)
	if err != nil {
		return r, fmt.Errorf("compare: %s: %w", path, err)
	}

	return r, nil
}
