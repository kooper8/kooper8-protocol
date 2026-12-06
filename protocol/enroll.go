package protocol

// Enrollment runs over plain HTTPS (server-auth TLS, pinned CA) before the
// agent has a client certificate, and over mTLS for renewals.
//
//	POST /v1/enroll  {joinToken, csr}  -> EnrollResponse   (no client cert)
//	POST /v1/renew   {csr}             -> EnrollResponse   (mTLS, current cert)
//
// The agent generates its private key in-cluster. Only the CSR leaves the
// cluster, so the control plane never sees or stores an agent private key.

const (
	EnrollPath = "/v1/enroll"
	RenewPath  = "/v1/renew"
)

type EnrollRequest struct {
	JoinToken string `json:"joinToken,omitempty"` // only for /v1/enroll
	CSR       string `json:"csr"`                 // PEM "CERTIFICATE REQUEST"
}

type EnrollResponse struct {
	ClusterID   string `json:"clusterId"`
	Certificate string `json:"certificate"` // PEM leaf, CN = cluster ID
	CABundle    string `json:"caBundle"`    // PEM, the CA that issued it
	NotAfter    int64  `json:"notAfter"`    // unix seconds
}

type ErrorResponse struct {
	Error string `json:"error"`
}
