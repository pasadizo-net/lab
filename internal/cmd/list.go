package cmd

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"text/tabwriter"

	"github.com/urfave/cli/v3"

	"github.com/pasadizo-net/lab/configs"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
)

const tabPadding = 2

func profilesCommand() *cli.Command {
	return &cli.Command{
		Name:  "profiles",
		Usage: "list the built-in profiles",
		Action: func(_ context.Context, c *cli.Command) error {
			files, err := fs.Glob(configs.FS, "profiles/*.toml")
			if err != nil {
				return fmt.Errorf("profiles: %w", err)
			}

			w := tabwriter.NewWriter(c.Root().Writer, 0, 0, tabPadding, ' ', 0)

			for _, f := range files {
				name := strings.TrimSuffix(strings.TrimPrefix(f, "profiles/"), ".toml")

				p, err := profile.Load(name, builtinProfile)
				if err != nil {
					return err //nolint:wrapcheck // profile names itself
				}

				_, _ = fmt.Fprintf(w, "%s\t%s\n", p.Name, p.Description)
			}

			return w.Flush()
		},
	}
}

func scenariosCommand() *cli.Command {
	return &cli.Command{
		Name:  "scenarios",
		Usage: "list the scenarios",
		Action: func(_ context.Context, c *cli.Command) error {
			w := tabwriter.NewWriter(c.Root().Writer, 0, 0, tabPadding, ' ', 0)

			for _, s := range scenario.Builtin() {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", s.Name, s.Kind, s.Description)
			}

			return w.Flush()
		},
	}
}
