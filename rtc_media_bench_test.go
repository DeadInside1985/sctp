package sctp

import (
	"testing"

	"github.com/pion/logging"
)

// Exercises ownership through the same gap ACK logic used on the receive path.
// Queue storage, the media input and the stream are reused between iterations.
func BenchmarkRTCMediaFrame(b *testing.B) {
	logger := logging.NewDefaultLoggerFactory().NewLogger("sctp-test")
	s := (&Association{maxPayloadSize: 1172, log: logger, streams: map[uint16]*Stream{}}).createStream(1, false)
	q := newPayloadQueue()
	input := make([]byte, 16000)
	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		frags, _ := s.packetize(input, PayloadTypeWebRTCBinary)
		for j, frag := range frags {
			frag.tsn = uint32(j)
			q.pushNoCheck(frag)
		}
		for j := range frags {
			q.markAsAcked(uint32(j))
			q.pop(uint32(j))
		}
	}
}

// releaseBenchmarkPacket is supplied by each implementation under test.
func BenchmarkRTCDataDatagram(b *testing.B) {
	data := &chunkPayloadData{tsn: 9, userData: make([]byte, 1172), payloadType: PayloadTypeWebRTCBinary}
	p := &packet{verificationTag: 7, sourcePort: 5000, destinationPort: 5000, chunks: []chunk{data}}
	a := &Association{peerVerificationTag: 7}
	b.ReportAllocs()
	b.SetBytes(1172)
	for i := 0; i < b.N; i++ {
		raw, err := a.marshalPacket(p)
		if err != nil {
			b.Fatal(err)
		}
		releaseBenchmarkPacket(raw)
	}
}
