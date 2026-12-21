package server

import "errors"

var (
	errDelegateMuxKey     = errors.New("delegation requires lowercase mux validator public keys")
	errPreferenceTooEarly = errors.New("preferences more than two epochs ahead")
	errCapConflict        = errors.New("different execution payment already received for proposal")
	errCapsFull           = errors.New("too many pending proposer preferences")
)
