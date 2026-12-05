//go:build ignore

// genicon 生成客户端图标（assets/homing.ico 用于分发，internal/ui/homing.png 用于 go:embed）。
//
// 用法（在 client-win 目录下）：
//
//	go run ./tools/genicon
//
// 图案：蓝底圆角方块 + 白色小房子 + 右下角绿色连接点（归途 = 回家的路）。
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"log"
	"os"
	"path/filepath"
)

const size = 32

func main() {
	img := drawIcon(size)
	dir := "assets"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	// PNG（给 go:embed 用；放在 internal/ui 包目录内）
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join("internal", "ui"), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("internal", "ui", "homing.png"), pngBuf.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}
	// ICO
	ico := encodeICO(img)
	if err := os.WriteFile(filepath.Join(dir, "homing.ico"), ico, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("genicon: wrote %s/homing.ico (%d bytes) and homing.png (%d bytes)",
		dir, len(ico), pngBuf.Len())
}

func drawIcon(n int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	// 圆角蓝底（竖向渐变）
	radius := 6.0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if insideRounded(x, y, n, radius) {
				t := float64(y) / float64(n-1)
				r := uint8(37 + (59-37)*t)
				g := uint8(99 + (130-99)*t)
				b := uint8(235 + (246-235)*t)
				img.SetNRGBA(x, y, color.NRGBA{r, g, b, 255})
			}
		}
	}
	white := color.NRGBA{255, 255, 255, 255}
	dark := color.NRGBA{30, 58, 138, 255}
	green := color.NRGBA{74, 222, 128, 255}
	// 屋顶（三角形）
	cx := n / 2
	roofTop := n * 5 / 32
	roofBottom := n * 15 / 32
	half := n * 11 / 32
	for y := roofTop; y <= roofBottom; y++ {
		frac := float64(y-roofTop) / float64(roofBottom-roofTop)
		w := int(frac * float64(half))
		for x := cx - w; x <= cx+w; x++ {
			setIfIn(img, x, y, white)
		}
	}
	// 房体
	for y := roofBottom + 1; y <= n*25/32; y++ {
		for x := n * 9 / 32; x <= n*23/32; x++ {
			setIfIn(img, x, y, white)
		}
	}
	// 门
	for y := n * 19 / 32; y <= n*25/32; y++ {
		for x := n * 14 / 32; x <= n*17/32; x++ {
			setIfIn(img, x, y, dark)
		}
	}
	// 右下角绿色连接点（圆）
	pcx, pcy, pr := n*25/32, n*24/32, n*4/32
	for y := pcy - pr; y <= pcy+pr; y++ {
		for x := pcx - pr; x <= pcx+pr; x++ {
			if (x-pcx)*(x-pcx)+(y-pcy)*(y-pcy) <= pr*pr {
				setIfIn(img, x, y, green)
			}
		}
	}
	return img
}

func insideRounded(x, y, n int, r float64) bool {
	if x < 0 || y < 0 || x >= n || y >= n {
		return false
	}
	fx, fy := float64(x)+0.5, float64(y)+0.5
	cornersX := []float64{r, float64(n) - r}
	cornersY := []float64{r, float64(n) - r}
	if (fx < r || fx > float64(n)-r) && (fy < r || fy > float64(n)-r) {
		// 四个角：判断到圆心的距离
		cx := cornersX[0]
		if fx > float64(n)/2 {
			cx = cornersX[1]
		}
		cy := cornersY[0]
		if fy > float64(n)/2 {
			cy = cornersY[1]
		}
		dx, dy := fx-cx, fy-cy
		return dx*dx+dy*dy <= r*r
	}
	return true
}

func setIfIn(img *image.NRGBA, x, y int, c color.NRGBA) {
	if x >= 0 && y >= 0 && x < img.Bounds().Dx() && y < img.Bounds().Dy() {
		img.SetNRGBA(x, y, c)
	}
}

// encodeICO 生成单尺寸 32 位 ICO（BITMAPINFOHEADER + BGRA 倒序 + AND 掩码）。
func encodeICO(img *image.NRGBA) []byte {
	n := img.Bounds().Dx()
	// ICONDIR(6) + ICONDIRENTRY(16) + BITMAPINFOHEADER(40) + XOR(n*n*4) + AND(n*n/8)
	andStride := ((n + 31) / 32) * 4
	xorSize := n * n * 4
	andSize := andStride * n
	imageSize := 40 + xorSize + andSize
	var out bytes.Buffer
	// ICONDIR
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	// ICONDIRENTRY
	out.WriteByte(byte(n))
	out.WriteByte(byte(n))
	out.WriteByte(0) // colorCount
	out.WriteByte(0) // reserved
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))                  // planes
	_ = binary.Write(&out, binary.LittleEndian, uint16(32))                 // bitCount
	_ = binary.Write(&out, binary.LittleEndian, uint32(imageSize))          // bytesInRes
	_ = binary.Write(&out, binary.LittleEndian, uint32(6+16))               // imageOffset
	// BITMAPINFOHEADER
	_ = binary.Write(&out, binary.LittleEndian, uint32(40))
	_ = binary.Write(&out, binary.LittleEndian, int32(n))
	_ = binary.Write(&out, binary.LittleEndian, int32(n*2)) // XOR+AND 两倍高
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(32))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(xorSize+andSize))
	_ = binary.Write(&out, binary.LittleEndian, int32(0))
	_ = binary.Write(&out, binary.LittleEndian, int32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	// XOR 位图：BGRA，自下而上
	for y := n - 1; y >= 0; y-- {
		for x := 0; x < n; x++ {
			c := img.NRGBAAt(x, y)
			out.WriteByte(c.B)
			out.WriteByte(c.G)
			out.WriteByte(c.R)
			out.WriteByte(c.A)
		}
	}
	// AND 掩码：全 0（不透明由 alpha 通道决定）
	out.Write(make([]byte, andSize))
	return out.Bytes()
}
