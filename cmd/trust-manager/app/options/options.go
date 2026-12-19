/*
Copyright 2021 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package options

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/rest"
	cliflag "k8s.io/component-base/cli/flag"

	"github.com/cert-manager/trust-manager/pkg/bundle/controller"

	_ "k8s.io/client-go/plugin/pkg/client/auth"
)

type LeaderElectionConfig struct {
	// If true, trust-manager will perform leader election between instances to
	// ensure no more than one instance of trust-manager operates at a time
	Enabled bool

	// The duration that non-leader candidates will wait after observing a leadership
	// renewal until attempting to acquire leadership of a led but unrenewed leader
	// slot. This is effectively the maximum duration that a leader can be stopped
	// before it is replaced by another candidate. This is only applicable if leader
	// election is enabled.
	LeaseDuration time.Duration

	// The interval between attempts by the acting master to renew a leadership slot
	// before it stops leading. This must be less than or equal to the lease duration.
	// This is only applicable if leader election is enabled.
	RenewDeadline time.Duration
}

// Options is a struct to hold options for trust-manager
type Options struct {
	kubeConfigFlags *genericclioptions.ConfigFlags

	// ReadyzPort if the port used to expose Prometheus metrics.
	ReadyzPort int
	// ReadyzPath if the HTTP path used to expose Prometheus metrics.
	ReadyzPath string

	// MetricsPort is the port for exposing Prometheus metrics on 0.0.0.0 on the
	// path '/metrics'.
	MetricsPort int

	// RestConfig is the shared based rest config to connect to the Kubernetes
	// API.
	RestConfig *rest.Config

	// Webhook are options specific to the Kubernetes Webhook.
	Webhook

	// Bundle are options specific to the Bundle controller.
	Bundle controller.Options

	// log are options controlling logging
	log logOptions

	LeaderElectionConfig LeaderElectionConfig

	TLSConfig TLSConfig
}

type TLSConfig struct {
	// MinVersion is the minimum TLS version supported.
	// Values are from tls package constants (https://pkg.go.dev/crypto/tls#pkg-constants).
	// If not specified, the default for the Go version will be used and may change over time.
	MinVersion string

	// CipherSuites is the list of allowed cipher suites for the webhook server.
	// Values are from tls package constants (https://pkg.go.dev/crypto/tls#pkg-constants).
	// Only affects TLS 1.2; TLS 1.3 cipher suites are not configurable in Go.
	// If not specified, the default for the Go version will be used and may change over time.
	CipherSuites []string

	// CurvePreferences is the list of allowed TLS key-exchange groups for the
	// webhook server, specified as numeric Go crypto/tls CurveID values.
	//
	// The name and value format match Kubernetes --tls-curve-preferences
	// (https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/).
	// The name refers to
	// elliptic curves for legacy reasons; the field also covers newer groups
	// such as hybrid post-quantum KEMs. The order of the list is ignored; Go
	// selects from the set using its own preference order.
	// Applies to TLS 1.2 and TLS 1.3; unlike CipherSuites, this is still
	// effective when the webhook is TLS 1.3-only.
	// If not specified, the default for the Go version will be used and may change over time.
	CurvePreferences []int32
}

type logOptions struct {
	format logFormat
	level  int
}

const (
	logFormatText logFormat = "text"
	logFormatJSON logFormat = "json"
)

type logFormat string

// String is used both by fmt.Print and by Cobra in help text
func (e *logFormat) String() string {
	if len(*e) == 0 {
		return string(logFormatText)
	}
	return string(*e)
}

// Set must have pointer receiver to avoid changing the value of a copy
func (e *logFormat) Set(v string) error {
	switch v {
	case "text", "json":
		*e = logFormat(v)
		return nil
	default:
		return errors.New(`must be one of "text" or "json"`)
	}
}

// Type is only used in help text
func (e *logFormat) Type() string {
	return "string"
}

// Webhook holds options specific to running the trust Webhook service.
type Webhook struct {
	Host    string
	Port    int
	CertDir string
}

// New constructs a new Options.
func New() *Options {
	return new(Options)
}

// Prepare adds Options flags to the CLI command.
func (o *Options) Prepare(cmd *cobra.Command) *Options {
	o.addFlags(cmd)
	return o
}

// NewLogger constructs a new root logger based on the CLI flags.
func (o *Options) NewLogger() logr.Logger {
	opts := &slog.HandlerOptions{
		// To avoid a breaking change in application configuration,
		// we negate the (configured) logr verbosity level to get the corresponding slog level
		Level: slog.Level(-o.log.level),
	}
	var handler slog.Handler = slog.NewTextHandler(os.Stdout, opts)
	if o.log.format == logFormatJSON {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	}

	slog.SetDefault(slog.New(handler))

	return logr.FromSlogHandler(handler)
}

// Complete will populate the remaining Options from the CLI flags. Must be run
// before consuming Options.
func (o *Options) Complete() error {
	var err error
	o.RestConfig, err = o.kubeConfigFlags.ToRESTConfig()
	if err != nil {
		return fmt.Errorf("failed to build kubernetes rest config: %s", err)
	}

	// Disable client-side rate limiting, we can rely on API priority and
	// fairness
	o.RestConfig.QPS = -1

	return nil
}

// addFlags add all Options flags to the given command.
func (o *Options) addFlags(cmd *cobra.Command) {
	var nfs cliflag.NamedFlagSets

	o.addAppFlags(nfs.FlagSet("App"))
	o.addBundleFlags(nfs.FlagSet("Bundle"))
	o.addLoggingFlags(nfs.FlagSet("Logging"))
	o.addWebhookFlags(nfs.FlagSet("Webhook"))
	o.addTLSConfigFlags(nfs.FlagSet("TLSConfig"))
	o.kubeConfigFlags = genericclioptions.NewConfigFlags(true)
	o.kubeConfigFlags.AddFlags(nfs.FlagSet("Kubernetes"))

	usageFmt := "Usage:\n  %s\n"
	cmd.SetUsageFunc(func(cmd *cobra.Command) error {
		fmt.Fprintf(cmd.OutOrStderr(), usageFmt, cmd.UseLine())
		cliflag.PrintSections(cmd.OutOrStderr(), nfs, 0)
		return nil
	})

	cmd.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\n\n"+usageFmt, cmd.Long, cmd.UseLine())
		cliflag.PrintSections(cmd.OutOrStdout(), nfs, 0)
	})

	fs := cmd.Flags()
	for _, f := range nfs.FlagSets {
		fs.AddFlagSet(f)
	}
}

func (o *Options) addAppFlags(fs *pflag.FlagSet) {
	fs.IntVar(&o.ReadyzPort,
		"readiness-probe-port", 6060,
		"Port to expose the readiness probe.")

	fs.StringVar(&o.ReadyzPath,
		"readiness-probe-path", "/readyz",
		"HTTP path to expose the readiness probe server.")

	fs.BoolVar(&o.LeaderElectionConfig.Enabled, "leader-elect", true, ""+
		"If true, trust-manager will perform leader election between instances to ensure no more "+
		"than one instance of trust-manager operates at a time")

	fs.DurationVar(&o.LeaderElectionConfig.LeaseDuration,
		"leader-election-lease-duration", time.Second*15,
		"Lease duration for leader election")

	fs.DurationVar(&o.LeaderElectionConfig.RenewDeadline,
		"leader-election-renew-deadline", time.Second*10,
		"Lease renew deadline for leader election.")

	fs.IntVar(&o.MetricsPort,
		"metrics-port", 9402,
		"Port to expose Prometheus metrics on 0.0.0.0 on path '/metrics'.")
}

func (o *Options) addBundleFlags(fs *pflag.FlagSet) {
	fs.StringVar(&o.Bundle.Namespace,
		"trust-namespace", "cert-manager",
		"Namespace to source trust bundles from.")

	fs.StringVar(&o.Bundle.DefaultPackageLocation,
		"default-package-location", "",
		"Path to a JSON file containing the default certificate package. If set, must be a valid package.")

	fs.BoolVar(&o.Bundle.SecretTargetsEnabled,
		"secret-targets-enabled", false,
		"Controls if secret targets are enabled in the Bundle API.")

	fs.BoolVar(&o.Bundle.FilterExpiredCerts,
		"filter-expired-certificates", false,
		"Filter expired certificates from the bundle.")

	fs.BoolVar(&o.Bundle.FilterNonCACerts,
		"filter-non-ca-certs", false,
		"Filter non-CA certificates, only CAs are used in the resulting Bundle")

	fs.StringSliceVar(&o.Bundle.TargetNamespaces,
		"target-namespaces", nil,
		"Comma-separated list of namespaces to limit both the manager and target caches.")
}

func (o *Options) addLoggingFlags(fs *pflag.FlagSet) {
	fs.Var(&o.log.format,
		"log-format",
		"Log format (text or json)")

	fs.IntVarP(&o.log.level,
		"log-level", "v", 1,
		"Log level (1-5).")
}

func (o *Options) addWebhookFlags(fs *pflag.FlagSet) {
	fs.StringVar(&o.Webhook.Host,
		"webhook-host", "0.0.0.0",
		"Host to serve webhook.")
	fs.IntVar(&o.Webhook.Port,
		"webhook-port", 6443,
		"Port to serve webhook.")
	fs.StringVar(&o.Webhook.CertDir,
		"webhook-certificate-dir", "/tls",
		"Directory where the Webhook certificate and private key are located. "+
			"Certificate and private key must be named 'tls.crt' and 'tls.key' "+
			"respectively.")
}

func (o *Options) addTLSConfigFlags(fs *pflag.FlagSet) {
	tlsPossibleVersions := cliflag.TLSPossibleVersions()
	fs.StringVar(&o.TLSConfig.MinVersion,
		"tls-min-version", "",
		"Minimum TLS version supported. "+
			"If omitted, the default Go minimum version will be used. "+
			"Possible values: "+strings.Join(tlsPossibleVersions, ","))

	tlsCipherPreferredValues := cliflag.PreferredTLSCipherNames()
	tlsCipherInsecureValues := cliflag.InsecureTLSCipherNames()
	fs.StringSliceVar(&o.TLSConfig.CipherSuites,
		"tls-cipher-suites", nil,
		"Comma-separated list of cipher suites for the webhook server. "+
			"If omitted, the default Go cipher suites will be used. "+
			"Only affects TLS 1.2; TLS 1.3 cipher suites are not configurable in Go. \n"+
			"Preferred values: "+strings.Join(tlsCipherPreferredValues, ", ")+". \n"+
			"Insecure values: "+strings.Join(tlsCipherInsecureValues, ", ")+".")

	// Numeric CurveIDs (not names) keep this flag aligned with kube-apiserver
	// and cliflag.TLSCurvePreferences. Example: 23=P-256, 29=X25519.
	fs.Int32SliceVar(&o.TLSConfig.CurvePreferences,
		"tls-curve-preferences", nil,
		"Comma-separated list of numeric Go crypto/tls CurveID values, "+
			"as the allowed key exchange mechanisms for the webhook server. "+
			"Applies to TLS 1.2 and TLS 1.3. "+
			"The supported values depend on the Go version used. "+
			"See https://pkg.go.dev/crypto/tls#CurveID for values supported for each Go version. "+
			"The order of the list is ignored, and key exchange mechanisms are chosen "+
			"by Go from this list using an internal preference order. "+
			"If omitted, the default Go curves will be used.")
}
