package ignores

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateFile(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "legacy code",
			input:    "# tfsec:ignore:AWS077\n",
			expected: "# tfsec:ignore:aws-s3-enable-versioning\n",
		},
		{
			name:     "renamed rule",
			input:    "# tfsec:ignore:aws-rds-backup-retention-specified\n",
			expected: "# tfsec:ignore:aws-rds-specify-backup-retention\n",
		},
		{
			name:     "renamed rule with expiry",
			input:    "# tfsec:ignore:aws-elbv2-alb-not-public:exp:2030-01-01\n",
			expected: "# tfsec:ignore:aws-elb-alb-not-public:exp:2030-01-01\n",
		},
		{
			name:     "renamed rule that is a prefix of another renamed rule",
			input:    "# tfsec:ignore:general-secrets-sensitive-in-attribute\n# tfsec:ignore:general-secrets-sensitive-in-attribute-value\n",
			expected: "# tfsec:ignore:general-secrets-no-plaintext-exposure\n# tfsec:ignore:general-secrets-no-plaintext-exposure\n",
		},
		{
			name:     "already migrated code is left untouched",
			input:    "# tfsec:ignore:google-compute-enable-shielded-vm\n# tfsec:ignore:google-compute-enable-shielded-vm-im\n",
			expected: "# tfsec:ignore:google-compute-enable-shielded-vm-im\n# tfsec:ignore:google-compute-enable-shielded-vm-im\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "main.tf")
			if err := os.WriteFile(path, []byte(test.input), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := RunMigration(path); err != nil {
				t.Fatal(err)
			}

			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(content) != test.expected {
				t.Errorf("expected:\n%s\ngot:\n%s", test.expected, string(content))
			}
		})
	}
}
