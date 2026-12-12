package share

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestDecodeQRImageAndLumaRoundTrip(t *testing.T) {
	payloads := []string{
		"http://127.0.0.1:40045/sub/token?key=a%2Bb%23c#QR%20subscription",
		"http://127.0.0.1:40049/sub/token?key=a%2Bb%23c#QR%20subscription",
		"http://127.0.0.1:40055/sub/token?key=a%2Bb%23c#QR%20subscription",
	}
	for _, text := range payloads {
		t.Run(text, func(t *testing.T) {
			encoded, err := ClientQR(text)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := base64.StdEncoding.DecodeString(encoded["png"])
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeQRImage(raw)
			if err != nil || got != text {
				t.Fatalf("DecodeQRImage = %q, %v; want %q", got, err, text)
			}

			decoded, err := png.Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			bounds := decoded.Bounds()
			width, height := bounds.Dx(), bounds.Dy()
			luma := make([]byte, width*height)
			for y := range height {
				for x := range width {
					luma[y*width+x] = color.GrayModel.Convert(decoded.At(bounds.Min.X+x, bounds.Min.Y+y)).(color.Gray).Y
				}
			}
			gotLuma, err := DecodeQRLuma(luma, width, height)
			if err != nil || gotLuma != text {
				t.Fatalf("DecodeQRLuma = %q, %v; want %q", gotLuma, err, text)
			}
		})
	}
}

func TestDecodeQRBounds(t *testing.T) {
	if _, err := DecodeQRImage(nil); err == nil || err.Error() != "invalid_qr_image" {
		t.Fatalf("empty image = %v; want invalid_qr_image", err)
	}
	if _, err := DecodeQRImage(make([]byte, MaxQRImageBytes+1)); err == nil || err.Error() != "invalid_qr_image" {
		t.Fatalf("oversized image = %v; want invalid_qr_image", err)
	}
	var wide bytes.Buffer
	if err := png.Encode(&wide, image.NewGray(image.Rect(0, 0, maxQRDimension+1, 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeQRImage(wide.Bytes()); err == nil || err.Error() != "invalid_qr_image" {
		t.Fatalf("over-wide image = %v; want invalid_qr_image", err)
	}
	if _, err := DecodeQRLuma(make([]byte, 16), 4, 5); err == nil || err.Error() != "invalid_qr_image" {
		t.Fatalf("mismatched luma len = %v; want invalid_qr_image", err)
	}
	if _, err := DecodeQRLuma(nil, 0, 10); err == nil || err.Error() != "invalid_qr_image" {
		t.Fatalf("zero luma dim = %v; want invalid_qr_image", err)
	}
	if _, err := DecodeQRLuma(make([]byte, 1), maxQRDimension, maxQRDimension); err == nil || err.Error() != "invalid_qr_image" {
		t.Fatalf("short luma = %v; want invalid_qr_image", err)
	}
	if _, err := DecodeQRLuma(make([]byte, maxQRDimension+1), maxQRDimension+1, 1); err == nil || err.Error() != "invalid_qr_image" {
		t.Fatalf("over-wide luma = %v; want invalid_qr_image", err)
	}
}

// A camera frame is bounded by its sides and its length only, as on Android before the decoder was shared: a
// 4096 x 4097 plane holds more than the 16M pixels an encoded image may decode to and still reads.
func TestDecodeQRLumaKeepsFrameBounds(t *testing.T) {
	const text = "http://127.0.0.1:40045/sub/token#QR"
	encoded, err := ClientQR(text)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded["png"])
	if err != nil {
		t.Fatal(err)
	}
	code, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	width, height := 4096, 4097
	if width*height <= maxQRPixels {
		t.Fatalf("frame of %d pixels does not exceed the image limit %d", width*height, maxQRPixels)
	}
	luma := bytes.Repeat([]byte{0xff}, width*height)
	bounds := code.Bounds()
	for y := range bounds.Dy() {
		for x := range bounds.Dx() {
			luma[y*width+x] = color.GrayModel.Convert(code.At(bounds.Min.X+x, bounds.Min.Y+y)).(color.Gray).Y
		}
	}
	if got, err := DecodeQRLuma(luma, width, height); err != nil || got != text {
		t.Fatalf("DecodeQRLuma(4096x4097) = %q, %v; want %q", got, err, text)
	}
}
