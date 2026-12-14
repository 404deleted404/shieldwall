module shieldwall

go 1.24

require golang.org/x/crypto v0.36.0

require (
	golang.org/x/net v0.21.0 // indirect
	golang.org/x/text v0.23.0 // indirect
)

// Mirrors used so the module vendors cleanly without golang.org access.
replace golang.org/x/crypto => github.com/golang/crypto v0.36.0

replace golang.org/x/net => github.com/golang/net v0.38.0

replace golang.org/x/text => github.com/golang/text v0.23.0

replace golang.org/x/sys => github.com/golang/sys v0.31.0
