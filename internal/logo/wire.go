// Package logo speaks the read-only subset of LOGO!Soft Comfort's TCP/10005
// protocol to Siemens LOGO! 8 (0BA8) base modules, re-implemented from the
// client's request/response frames. It is used by the scanner's detection and
// firmware/state enrichment only; nyxr does not decrypt or recover device
// credentials.
package logo

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// Port is the LOGO!Soft Comfort management port.
const Port = 10005

// BuildRequest frames one command in the TcpLogo8 request layout: a 4-byte
// header carrying the signature, total length and request flags, eight reserved
// bytes, a 12-byte command name, and a 4-byte request-timeout field, followed by
// any parameters.
func BuildRequest(cmd string, params []byte) []byte {
	name := make([]byte, 12)
	copy(name, cmd)
	length := uint32(28 + len(params))
	header := uint32(0x4B) | (length << 12) | (0b111 << 29)
	buf := make([]byte, 0, int(length))
	buf = binary.LittleEndian.AppendUint32(buf, header)
	buf = append(buf, make([]byte, 8)...)
	buf = append(buf, name...)
	buf = binary.LittleEndian.AppendUint32(buf, 10000) // request-timeout field (ms)
	return append(buf, params...)
}

// Exchange sends one command and returns the device result code (0 = OK) and the
// response payload. It frames the reply from its 16-byte header, so callers get
// exactly one command's bytes and the socket stays positioned for the next.
func Exchange(conn net.Conn, cmd string, params []byte, timeout time.Duration) (int32, []byte, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, nil, err
	}
	if _, err := conn.Write(BuildRequest(cmd, params)); err != nil {
		return 0, nil, err
	}
	head := make([]byte, 16)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, nil, err
	}
	if head[0] != 0x4b {
		return 0, nil, fmt.Errorf("not a LOGO!Soft reply (signature %#x)", head[0])
	}
	h := binary.LittleEndian.Uint32(head)
	length := int((h >> 12) & 0x1FFF)
	result := int32(binary.LittleEndian.Uint32(head[12:]))
	if length < 16 || length > 16+8192 {
		return result, nil, fmt.Errorf("implausible reply length %d", length)
	}
	body := make([]byte, length-16)
	if _, err := io.ReadFull(conn, body); err != nil {
		return result, nil, err
	}
	return result, body, nil
}
