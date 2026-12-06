package sctp

import (
	"bytes"
	"errors"
	"testing"
)

func releaseBenchmarkPacket(raw []byte) { releaseOutboundPacket(raw) }

func TestRTCAckAndRetransmit(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		s := newTestPacketizingStream(t, interleaved, 1172)
		a := newRackTestAssoc(t)
		input := bytes.Repeat([]byte{0xa5}, 16000)
		frags, _ := s.packetize(input, PayloadTypeWebRTCBinary)
		clear(input)
		head := frags[0]
		frame := head.sendFrame
		if frame == nil {
			t.Fatal("expected a frame")
		}
		a.cumulativeTSNAckPoint = 0
		for i, c := range frags {
			c.tsn = uint32(i + 1)
			a.inflightQueue.pushNoCheck(c)
		}
		ack := func(cum uint32, gaps ...gapAckBlock) {
			t.Helper()
			_, _, _, _, _, err := a.processSelectiveAck(&chunkSelectiveAck{cumulativeTSNAck: cum, gapAckBlocks: gaps})
			if err != nil {
				t.Fatal(err)
			}
			a.cumulativeTSNAckPoint = cum // advanced by the SACK caller after a successful pass
		}
		// ACK the head cumulatively, then report every remaining TSN except 2.
		ack(1, gapAckBlock{start: 2, end: uint16(len(frags) - 1)})
		ack(1, gapAckBlock{start: 2, end: uint16(len(frags) - 1)})
		if head.sendFrame != frame || head.frameFragments != 1 {
			t.Fatal("early return or repeat ACK counted twice")
		}
		other, _ := s.packetize(bytes.Repeat([]byte{0x36}, 16000), PayloadTypeWebRTCBinary)
		if other[0].sendFrame == frame {
			t.Fatal("reused a frame with one missing TSN")
		}
		p := &packet{verificationTag: 1, sourcePort: 10, destinationPort: 11, chunks: []chunk{frags[1]}}
		raw, err := a.marshalPacket(p)
		if err != nil {
			t.Fatal(err)
		}
		ack(uint32(len(frags)))
		if head.sendFrame != nil || head.frameFragments != 0 {
			t.Fatal("last ACK failed to release")
		}
		// The datagram gathered before the ACK must still be valid for Write.
		decoded := &packet{}
		if err = decoded.unmarshal(true, raw); err != nil {
			t.Fatal(err)
		}
		got := decoded.chunks[0].(*chunkPayloadData)
		if !bytes.Equal(got.userData, bytes.Repeat([]byte{0xa5}, 1172)) {
			t.Fatal("retransmit data corrupted")
		}
		releaseOutboundPacket(raw)
		for _, c := range other {
			c.releaseFrameFragment()
		}
	}
}

func TestRTCRecycledDatagrams(t *testing.T) {
	for _, interleaved := range []bool{false, true} {
		for _, n := range []int{1, 1000, 1171, 1172, 1173, 1248, 1249, 1252, 1253, 1254, 2000} {
			pay := bytes.Repeat([]byte{0x76}, n)
			c := &chunkPayloadData{tsn: 23, userData: pay, iData: interleaved, beginningFragment: true, payloadType: PayloadTypeWebRTCBinary}
			p := &packet{sourcePort: 0xaabb, destinationPort: 0x9988, verificationTag: 0x11334455, chunks: []chunk{c}}
			for _, crc := range []bool{true, false, true, false} {
				want, err := p.marshal(crc)
				if err != nil {
					t.Fatal(err)
				}
				got, err := p.marshalOutbound(crc)
				if err != nil || !bytes.Equal(want, got) {
					t.Fatalf("IData=%v n=%d crc=%v err=%v", interleaved, n, crc, err)
				}
				// Dirty checksum and padding so the next borrower can't rely on zero-filled storage.
				for i := range got {
					got[i] = 0x55
				}
				releaseOutboundPacket(got)
			}
		}
	}
}

func TestRTCRejectedFrame(t *testing.T) {
	s := newTestPacketizingStream(t, true, 1172)
	s.association.SetMaxMessageSize(65536)
	before := len(idleMediaFrames)
	n, err := s.WriteSCTP(make([]byte, 16000), PayloadTypeWebRTCBinary)
	if n != 0 || !errors.Is(err, ErrPayloadDataStateNotExist) || s.BufferedAmount() != 0 {
		t.Fatalf("rejected write: n=%d err=%v buffered=%d", n, err, s.BufferedAmount())
	}
	if len(idleMediaFrames) < max(1, before) {
		t.Fatal("buffer from rejected frame was lost")
	}
}

func TestRTCFrameSizeBoundaries(t *testing.T) {
	s := newTestPacketizingStream(t, false, 1172)
	for _, n := range []int{1, 1172, 15359, 15360, 15999, 16000, 16383, 16384, 16385} {
		source := bytes.Repeat([]byte{0xac}, n)
		chunks, _ := s.packetize(source, PayloadTypeWebRTCBinary)
		wantPool := n >= 15360 && n <= 16384
		if (chunks[0].sendFrame != nil) != wantPool {
			t.Fatal(n)
		}
		clear(source)
		var total int
		for i := len(chunks) - 1; i >= 0; i-- {
			c := chunks[i]
			if !bytes.Equal(c.userData, bytes.Repeat([]byte{0xac}, len(c.userData))) {
				t.Fatal(n)
			}
			total += len(c.userData)
			c.releaseFrameFragment()
			c.releaseFrameFragment()
		}
		if total != n || chunks[0].sendFrame != nil {
			t.Fatal(n, total)
		}
	}
}
