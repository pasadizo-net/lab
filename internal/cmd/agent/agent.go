//go:build linux

// Package agent holds the hidden commands the lab starts inside its own
// namespaces: the filter, the targets and the probe. Each refuses to run
// outside the sandbox.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/urfave/cli/v3"

	"github.com/pasadizo-net/lab/internal/infra/nfq"
	"github.com/pasadizo-net/lab/internal/infra/probe"
	"github.com/pasadizo-net/lab/internal/infra/sandbox"
	"github.com/pasadizo-net/lab/internal/infra/target"
)

// Command returns the hidden agent group.
func Command() *cli.Command {
	return &cli.Command{
		Name:   "agent",
		Usage:  "the lab's own processes inside the sandbox (not for direct use)",
		Hidden: true,
		Commands: []*cli.Command{
			leaf("filter", "the NFQUEUE filter program", nfq.Run),
			leaf("target", "the HTTP, HTTPS, echo and DNS targets", target.Run),
			leaf("probe", "the client-side measurement", func(ctx context.Context, cfg probe.Config) error {
				return probe.Run(ctx, cfg, os.Stdout)
			}),
		},
	}
}

// config is the configuration of one of the agents.
type config interface {
	nfq.Config | target.Config | probe.Config
}

func leaf[C config](name, usage string, run func(context.Context, C) error) *cli.Command {
	return &cli.Command{
		Name:  name,
		Usage: usage,
		Flags: []cli.Flag{&cli.StringFlag{Name: "config", Required: true, Usage: "JSON configuration written by the runner"}},
		Action: func(ctx context.Context, c *cli.Command) error {
			err := sandbox.RequireInside()
			if err != nil {
				return err //nolint:wrapcheck // sandbox names itself
			}

			b, err := os.ReadFile(c.String("config"))
			if err != nil {
				return fmt.Errorf("agent %s: %w", name, err)
			}

			var cfg C

			err = json.Unmarshal(b, &cfg)
			if err != nil {
				return fmt.Errorf("agent %s: %w", name, err)
			}

			return run(ctx, cfg)
		},
	}
}
