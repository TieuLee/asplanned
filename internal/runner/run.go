package runner

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
)

// ShowJSON runs `<tf> show -json <planFile>` with no credentials at all.
// show loads provider schemas, which starts provider code, so it must not see
// the caller's credentials either.
func ShowJSON(tf, planFile, region string) ([]byte, error) {
	cmd := exec.Command(tf, "show", "-json", planFile)
	cmd.Env = CleanEnv(os.Environ(), region, nil)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s show -json %s: %v: %s", tf, planFile, err, errb.String())
	}
	return out.Bytes(), nil
}

// Run starts the command with a clean environment holding only creds and
// the extra variables (for Azure, the apply identity's settings).
func Run(args []string, region string, c *Creds, extra ...string) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(CleanEnv(os.Environ(), region, c), extra...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
