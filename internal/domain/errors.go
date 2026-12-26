package domain

import (
	"errors"
	"net/http"
)

// Unauthenticated is a request whose login was refused, with the reason category.
type Unauthenticated struct{ Reason string }

func (u *Unauthenticated) Error() string { return "unauthenticated: " + u.Reason }

// Code is a fixed refusal code; it is all a caller learns about a failure.
type Code string

// The refusal codes.
const (
	CodeForbidden         Code = "forbidden"
	CodeNotFound          Code = "not_found"
	CodeHelmOwned         Code = "helm_owned"
	CodeNameTaken         Code = "name_taken"
	CodeInvalidInput      Code = "invalid_input"
	CodeTooLarge          Code = "too_large"
	CodeInvalidFile       Code = "invalid_file"
	CodeSeveralDocuments  Code = "several_documents"
	CodeRulesRefused      Code = "rules_refused"
	CodeRecipientsRefused Code = "recipients_refused"
	CodeBadPath           Code = "bad_path"
	CodeDecryptFailed     Code = "decrypt_failed"
	CodeFileChanged       Code = "file_changed"
	CodeLinkGone          Code = "link_gone"
	CodeInternal          Code = "internal"
)

// Status is the HTTP status of the code.
func (c Code) Status() int {
	switch c {
	case CodeForbidden:
		return http.StatusForbidden
	case CodeNotFound:
		return http.StatusNotFound
	case CodeHelmOwned, CodeNameTaken, CodeFileChanged:
		return http.StatusConflict
	case CodeInvalidInput:
		return http.StatusBadRequest
	case CodeTooLarge:
		return http.StatusRequestEntityTooLarge
	case CodeLinkGone:
		return http.StatusGone
	case CodeInternal:
		return http.StatusInternalServerError
	default:
		return http.StatusUnprocessableEntity
	}
}

// Error is a refusal: a code, and optionally the place it applies to, such as
// "edits[1]". At is never text taken from the input.
type Error struct {
	Code Code
	At   string
}

func (e *Error) Error() string {
	if e.At == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.At
}

// Refuse is the refusal with code c.
func Refuse(c Code) error { return &Error{Code: c} }

// RefuseAt is the refusal with code c at the place at.
func RefuseAt(c Code, at string) error { return &Error{Code: c, At: at} }

// CodeOf is the code of err: "" for nil, internal for anything that is no *Error.
func CodeOf(err error) Code {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeInternal
}
