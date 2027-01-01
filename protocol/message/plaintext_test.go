package message

import "testing"

func FuzzNewPlaintextFromBytes(f *testing.F) {
	f.Add([]byte{plaintextContextIdentifier, 1, 2, 3, paddingBoundary})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = NewPlaintextFromBytes(data)
	})
}
