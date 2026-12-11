package chriscord

// mediashape.go — a picture's width and height, read from the start of the
// file (no decoding), so they can go along with the upload. Every app then
// knows a picture's shape before downloading it and keeps its space in the
// chat, instead of the chat jumping as pictures arrive.
//
// Widths and heights are as the picture is shown: a phone photo whose EXIF
// says "turned 90°" has them swapped, the way browsers and iOS show it.

import (
	"bytes"
	"encoding/binary"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"os"
)

// maxShapeSide: anything claiming to be larger than this is ignored.
const maxShapeSide = 1 << 16

// imageShapeOf: the width and height of the picture at path, or 0, 0 if
// it isn't one this can read (JPEG, PNG, GIF, WebP).
func imageShapeOf(path string) (int, int) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	head := make([]byte, 256<<10) // EXIF lives at the start of a JPEG
	n, _ := io.ReadFull(f, head)
	return imageShape(head[:n])
}

// imageShape: the shape of the picture whose first bytes are head.
func imageShape(head []byte) (int, int) {
	w, h := webpShape(head)
	if w == 0 {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(head))
		if err != nil {
			return 0, 0
		}
		w, h = cfg.Width, cfg.Height
	}
	if w <= 0 || h <= 0 || w > maxShapeSide || h > maxShapeSide {
		return 0, 0
	}
	if o := jpegOrientation(head); o >= 5 && o <= 8 {
		w, h = h, w // turned a quarter: shown on its side
	}
	return w, h
}

// fitShape keeps a reported shape sensible (0, 0 if it isn't).
func fitShape(w, h int) (int, int) {
	if w <= 0 || h <= 0 || w > maxShapeSide || h > maxShapeSide {
		return 0, 0
	}
	return w, h
}

// webpShape reads a WebP's canvas size from its header (the standard
// library has no WebP decoder).
func webpShape(b []byte) (int, int) {
	if len(b) < 30 || string(b[0:4]) != "RIFF" || string(b[8:12]) != "WEBP" {
		return 0, 0
	}
	le24 := func(p []byte) int { return int(p[0]) | int(p[1])<<8 | int(p[2])<<16 }
	switch string(b[12:16]) {
	case "VP8X": // extended: canvas size minus one, 24 bits each
		return le24(b[24:27]) + 1, le24(b[27:30]) + 1
	case "VP8 ": // lossy: after the frame tag and start code
		if b[23] != 0x9d || b[24] != 0x01 || b[25] != 0x2a {
			return 0, 0
		}
		return int(binary.LittleEndian.Uint16(b[26:28]) & 0x3fff), int(binary.LittleEndian.Uint16(b[28:30]) & 0x3fff)
	case "VP8L": // lossless: 14 bits each, minus one
		if b[20] != 0x2f {
			return 0, 0
		}
		v := binary.LittleEndian.Uint32(b[21:25])
		return int(v&0x3fff) + 1, int(v>>14&0x3fff) + 1
	}
	return 0, 0
}

// jpegOrientation: the EXIF orientation of a JPEG (1–8), 0 if it has none.
func jpegOrientation(b []byte) int {
	if len(b) < 4 || b[0] != 0xff || b[1] != 0xd8 {
		return 0
	}
	i := 2
	for i+4 <= len(b) {
		if b[i] != 0xff {
			return 0
		}
		marker := b[i+1]
		if marker == 0xd9 || marker == 0xda { // end, or the picture itself
			return 0
		}
		size := int(binary.BigEndian.Uint16(b[i+2 : i+4]))
		if size < 2 || i+2+size > len(b) {
			return 0
		}
		seg := b[i+4 : i+2+size]
		if marker == 0xe1 && len(seg) > 14 && string(seg[:6]) == "Exif\x00\x00" {
			return tiffOrientation(seg[6:])
		}
		i += 2 + size
	}
	return 0
}

// tiffOrientation finds tag 0x0112 in the first directory of an EXIF block.
func tiffOrientation(t []byte) int {
	if len(t) < 8 {
		return 0
	}
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 0
	}
	off := int(bo.Uint32(t[4:8]))
	if off < 8 || off+2 > len(t) {
		return 0
	}
	count := int(bo.Uint16(t[off : off+2]))
	for k := 0; k < count; k++ {
		e := off + 2 + k*12
		if e+12 > len(t) {
			return 0
		}
		if bo.Uint16(t[e:e+2]) == 0x0112 {
			v := int(bo.Uint16(t[e+8 : e+10]))
			if v >= 1 && v <= 8 {
				return v
			}
			return 0
		}
	}
	return 0
}
