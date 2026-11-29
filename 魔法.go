package main

// 魔法 over WebSocket 的本地后端：监听 Unix Domain Socket，解析魔法协议头，
// 连接目标站点并双向转发。整个程序只用标准库，可纯静态编译。

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	version     byte = 0x00
	cmdTCP      byte = 0x01
	cmdUDP      byte = 0x02
	atypIPv4    byte = 0x01
	atypDomain  byte = 0x02
	atypIPv6    byte = 0x03
	dialTimeout      = 10 * time.Second
)

var expectedUUID [16]byte

func init() {
	s := os.Getenv("UUID")
	if s == "" {
		s = "0ff0350e-c001-495b-a6a1-13b962590375"
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		log.Fatalf("invalid UUID: %q", s)
	}
	copy(expectedUUID[:], b)
}

func main() {
	sock := os.Getenv("SOCKET_PATH")
	if sock == "" {
		sock = "/tmp/magic.sock"
	}
	_ = os.Remove(sock)

	ln, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatalf("listen %s: %v", sock, err)
	}
	defer ln.Close()
	_ = os.Chmod(sock, 0600)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-quit
		_ = ln.Close()
		_ = os.Remove(sock)
		os.Exit(0)
	}()

	log.Printf("魔法服务监听于 %s", sock)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept: %v", err)
			continue
		}
		go handle(c)
	}
}

type request struct {
	cmd    byte
	target string
}

func handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 64*1024)

	req, err := readRequest(br)
	if err != nil {
		log.Printf("header: %v", err)
		return
	}
	switch req.cmd {
	case cmdTCP:
		handleTCP(c, br, req.target)
	case cmdUDP:
		handleUDP(c, br)
	default:
		log.Printf("unsupported cmd: %d", req.cmd)
	}
}

// VER(1) + UUID(16) + ADDON_LEN(1) + ADDONS + CMD(1) + PORT(2) + ATYP(1) + ADDR
func readRequest(r *bufio.Reader) (request, error) {
	var req request

	ver, err := r.ReadByte()
	if err != nil {
		return req, err
	}
	if ver != version {
		return req, fmt.Errorf("unexpected version: %d", ver)
	}

	var uuid [16]byte
	if _, err := io.ReadFull(r, uuid[:]); err != nil {
		return req, err
	}
	if uuid != expectedUUID {
		return req, errors.New("uuid mismatch")
	}

	addonLen, err := r.ReadByte()
	if err != nil {
		return req, err
	}
	if _, err := io.CopyN(io.Discard, r, int64(addonLen)); err != nil {
		return req, err
	}

	cmd, err := r.ReadByte()
	if err != nil {
		return req, err
	}
	req.cmd = cmd

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return req, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	atyp, err := r.ReadByte()
	if err != nil {
		return req, err
	}
	host, err := readAddr(r, atyp)
	if err != nil {
		return req, err
	}
	req.target = net.JoinHostPort(host, strconv.Itoa(int(port)))
	return req, nil
}

func readAddr(r *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case atypDomain:
		l, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	case atypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", fmt.Errorf("unexpected atyp: %d", atyp)
	}
}

func handleTCP(c net.Conn, br *bufio.Reader, target string) {
	d := net.Dialer{Timeout: dialTimeout}
	out, err := d.Dial("tcp", target)
	if err != nil {
		log.Printf("dial %s: %v", target, err)
		return
	}
	defer out.Close()

	// 响应头：VER + ADDON_LEN(0)
	if _, err := c.Write([]byte{version, 0x00}); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		// 必须从 br 读，否则 bufio 预读的 payload 会丢失
		_, _ = io.Copy(out, br)
		if tc, ok := out.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, out)
		if uc, ok := c.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func handleUDP(c net.Conn, br *bufio.Reader) {
	if _, err := c.Write([]byte{version, 0x00}); err != nil {
		return
	}

	var mu sync.Mutex
	sessions := make(map[string]*net.UDPConn)
	defer func() {
		for _, u := range sessions {
			_ = u.Close()
		}
	}()

	for {
		port, host, payload, err := readUDPPacket(br)
		if err != nil {
			return
		}
		target := net.JoinHostPort(host, strconv.Itoa(int(port)))

		u, ok := sessions[target]
		if !ok {
			raddr, err := net.ResolveUDPAddr("udp", target)
			if err != nil {
				continue
			}
			u, err = net.DialUDP("udp", nil, raddr)
			if err != nil {
				continue
			}
			sessions[target] = u
			go func(u *net.UDPConn, target string) {
				buf := make([]byte, 64*1024)
				for {
					n, err := u.Read(buf)
					if err != nil {
						return
					}
					h, ps, err := net.SplitHostPort(target)
					if err != nil {
						return
					}
					p, _ := strconv.Atoi(ps)
					mu.Lock()
					_, err = c.Write(encodeUDPPacket(uint16(p), h, buf[:n]))
					mu.Unlock()
					if err != nil {
						return
					}
				}
			}(u, target)
		}
		_, _ = u.Write(payload)
	}
}

// 每个 UDP 包：PORT(2) + ATYP(1) + ADDR + LEN(2) + PAYLOAD
func readUDPPacket(r *bufio.Reader) (uint16, string, []byte, error) {
	var b2 [2]byte
	if _, err := io.ReadFull(r, b2[:]); err != nil {
		return 0, "", nil, err
	}
	port := binary.BigEndian.Uint16(b2[:])

	atyp, err := r.ReadByte()
	if err != nil {
		return 0, "", nil, err
	}
	host, err := readAddr(r, atyp)
	if err != nil {
		return 0, "", nil, err
	}
	if _, err := io.ReadFull(r, b2[:]); err != nil {
		return 0, "", nil, err
	}
	length := binary.BigEndian.Uint16(b2[:])
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, "", nil, err
	}
	return port, host, payload, nil
}

func encodeUDPPacket(port uint16, host string, payload []byte) []byte {
	buf := make([]byte, 0, 2+1+1+len(host)+2+len(payload))
	var b2 [2]byte
	binary.BigEndian.PutUint16(b2[:], port)
	buf = append(buf, b2[:]...)

	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			buf = append(buf, atypIPv4)
			buf = append(buf, v4...)
		} else {
			buf = append(buf, atypIPv6)
			buf = append(buf, ip.To16()...)
		}
	} else {
		buf = append(buf, atypDomain, byte(len(host)))
		buf = append(buf, host...)
	}

	binary.BigEndian.PutUint16(b2[:], uint16(len(payload)))
	buf = append(buf, b2[:]...)
	return append(buf, payload...)
}
