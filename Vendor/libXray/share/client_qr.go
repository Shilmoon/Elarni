package share

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"unicode/utf8"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

const (
	// MaxQRImageBytes caps raw encoded QR image input across desktop and Android.
	MaxQRImageBytes = 8 * 1024 * 1024
	maxQRDimension  = 8192
	maxQRPixels     = 16 * 1024 * 1024
	maxQRTextBytes  = 4 * 1024 * 1024
)

// ClientQR encodes locally. Large profiles remain available through Copy.
func ClientQR(text string) (map[string]string, error) {
	if text == "" || len(text) > maxQRTextBytes || !utf8.ValidString(text) {
		return nil, errors.New("invalid sharing payload")
	}
	result := map[string]string{}
	if len(text) > 2800 {
		return result, nil
	}
	matrix, err := qrcode.NewQRCodeWriter().EncodeWithoutHint(text, gozxing.BarcodeFormat_QR_CODE, 384, 384)
	if err != nil {
		return nil, errors.New("QR encoding failed")
	}
	var data bytes.Buffer
	if err := png.Encode(&data, matrix); err != nil {
		return nil, errors.New("QR encoding failed")
	}
	result["png"] = base64.StdEncoding.EncodeToString(data.Bytes())
	return result, nil
}

// DecodeQRImage decodes a PNG/JPEG/GIF QR image with bounded size and dimensions.
func DecodeQRImage(data []byte) (string, error) {
	if len(data) == 0 || len(data) > MaxQRImageBytes {
		return "", errors.New("invalid_qr_image")
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width <= 0 || config.Height <= 0 || config.Width > maxQRDimension || config.Height > maxQRDimension || int64(config.Width)*int64(config.Height) > maxQRPixels {
		return "", errors.New("invalid_qr_image")
	}
	decoded, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", errors.New("invalid_qr_image")
	}
	return decodeQR(decoded)
}

// DecodeQRLuma reads a camera frame's brightness plane, width*height bytes row by row,
// so a frame needs no image file in between.
func DecodeQRLuma(luma []byte, width, height int) (string, error) {
	if width <= 0 || height <= 0 || width > maxQRDimension || height > maxQRDimension || int64(width)*int64(height) > maxQRPixels || len(luma) != width*height {
		return "", errors.New("invalid_qr_image")
	}
	return decodeQR(&image.Gray{Pix: luma, Stride: width, Rect: image.Rect(0, 0, width, height)})
}

func decodeQR(decoded image.Image) (string, error) {
	bitmap, err := gozxing.NewBinaryBitmapFromImage(decoded)
	if err != nil {
		return "", errors.New("invalid_qr_image")
	}
	result, err := qrcode.NewQRCodeReader().Decode(bitmap, map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_TRY_HARDER: true})
	if err != nil {
		// Exported monochrome codes need no perspective detection. Certain QR
		// masks confuse the finder scan used for photographs and camera frames.
		result, err = qrcode.NewQRCodeReader().Decode(bitmap, map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_PURE_BARCODE: true})
	}
	if err != nil || len(result.GetText()) == 0 || len(result.GetText()) > maxQRTextBytes {
		return "", errors.New("invalid_qr_image")
	}
	return result.GetText(), nil
}
