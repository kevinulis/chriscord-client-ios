package chriscord

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/jpeg"
	"image/png"
	"testing"
)

func TestImageShapePNG(t *testing.T) {
	var b bytes.Buffer
	png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 40, 30)))
	if w, h := imageShape(b.Bytes()); w != 40 || h != 30 {
		t.Fatalf("got %dx%d", w, h)
	}
}

// A phone photo stored 40×30 but marked "turned 90°" is shown 30×40.
func TestImageShapeJPEGTurned(t *testing.T) {
	var b bytes.Buffer
	jpeg.Encode(&b, image.NewRGBA(image.Rect(0, 0, 40, 30)), nil)
	raw := b.Bytes()
	tiff := []byte("MM\x00\x2a\x00\x00\x00\x08\x00\x01")
	entry := make([]byte, 12)
	binary.BigEndian.PutUint16(entry[0:], 0x0112)
	binary.BigEndian.PutUint16(entry[2:], 3)
	binary.BigEndian.PutUint32(entry[4:], 1)
	binary.BigEndian.PutUint16(entry[8:], 6)
	tiff = append(append(tiff, entry...), 0, 0, 0, 0)
	seg := append([]byte("Exif\x00\x00"), tiff...)
	app1 := []byte{0xff, 0xe1, 0, 0}
	binary.BigEndian.PutUint16(app1[2:], uint16(len(seg)+2))
	out := append(append(append([]byte{0xff, 0xd8}, app1...), seg...), raw[2:]...)
	if o := jpegOrientation(out); o != 6 {
		t.Fatalf("orientation %d", o)
	}
	if w, h := imageShape(out); w != 30 || h != 40 {
		t.Fatalf("got %dx%d", w, h)
	}
}

func TestImageShapeWebP(t *testing.T) {
	b := make([]byte, 30)
	copy(b, "RIFF\x00\x00\x00\x00WEBPVP8X")
	w, h := 1919, 1079 // stored minus one
	b[24], b[25], b[26] = byte(w), byte(w>>8), byte(w>>16)
	b[27], b[28], b[29] = byte(h), byte(h>>8), byte(h>>16)
	if gw, gh := imageShape(b); gw != 1920 || gh != 1080 {
		t.Fatalf("got %dx%d", gw, gh)
	}
	if gw, gh := imageShape([]byte("not a picture")); gw != 0 || gh != 0 {
		t.Fatalf("got %dx%d for junk", gw, gh)
	}
}
