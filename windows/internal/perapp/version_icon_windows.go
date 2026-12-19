package perapp

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modVersion                 = windows.NewLazySystemDLL("version.dll")
	procGetFileVersionInfoSize = modVersion.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfo     = modVersion.NewProc("GetFileVersionInfoW")
	procVerQueryValue          = modVersion.NewProc("VerQueryValueW")

	modShell32        = windows.NewLazySystemDLL("shell32.dll")
	procSHGetFileInfo = modShell32.NewProc("SHGetFileInfoW")

	modUser32       = windows.NewLazySystemDLL("user32.dll")
	procGetIconInfo = modUser32.NewProc("GetIconInfo")
	procDestroyIcon = modUser32.NewProc("DestroyIcon")
	procGetDC       = modUser32.NewProc("GetDC")
	procReleaseDC   = modUser32.NewProc("ReleaseDC")

	modGdi32         = windows.NewLazySystemDLL("gdi32.dll")
	procGetDIBits    = modGdi32.NewProc("GetDIBits")
	procDeleteObject = modGdi32.NewProc("DeleteObject")
	procGetObjectW   = modGdi32.NewProc("GetObjectW")

	iconCache sync.Map
)

const (
	shgfiIcon      = 0x000000100
	shgfiSmallIcon = 0x000000001
)

type shFileInfo struct {
	hIcon         windows.Handle
	iIcon         int32
	dwAttributes  uint32
	szDisplayName [260]uint16
	szTypeName    [80]uint16
}

type iconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  windows.Handle
	hbmColor windows.Handle
}

type bitmapObj struct {
	bmType       int32
	bmWidth      int32
	bmHeight     int32
	bmWidthBytes int32
	bmPlanes     uint16
	bmBitsPixel  uint16
	bmBits       uintptr
}

type bitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

// ReadExeDisplayName извлекает человекочитаемое имя программы (FileDescription / ProductName) из ресурсов .exe.
func ReadExeDisplayName(exePath string) string {
	fallback := strings.TrimSuffix(filepath.Base(exePath), filepath.Ext(exePath))
	p16, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return fallback
	}
	var handle uint32
	sz, _, _ := procGetFileVersionInfoSize.Call(uintptr(unsafe.Pointer(p16)), uintptr(unsafe.Pointer(&handle)))
	if sz == 0 || sz > 2*1024*1024 {
		return fallback
	}

	buf := make([]byte, sz)
	ok, _, _ := procGetFileVersionInfo.Call(uintptr(unsafe.Pointer(p16)), 0, sz, uintptr(unsafe.Pointer(&buf[0])))
	if ok == 0 {
		return fallback
	}

	langCode := readFirstLangCode(buf)
	for _, field := range []string{"FileDescription", "ProductName"} {
		if val := queryVerString(buf, fmt.Sprintf(`\StringFileInfo\%s\%s`, langCode, field)); val != "" {
			return val
		}
	}
	return fallback
}

func readFirstLangCode(buf []byte) string {
	sub, _ := syscall.UTF16PtrFromString(`\VarFileInfo\Translation`)
	var ptr *byte
	var length uint32
	ok, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(sub)),
		uintptr(unsafe.Pointer(&ptr)),
		uintptr(unsafe.Pointer(&length)),
	)
	if ok != 0 && length >= 4 && ptr != nil {
		raw := unsafe.Slice(ptr, 4)
		lang := binary.LittleEndian.Uint16(raw[0:2])
		cp := binary.LittleEndian.Uint16(raw[2:4])
		return fmt.Sprintf("%04x%04x", lang, cp)
	}
	return "040904b0"
}

func queryVerString(buf []byte, query string) string {
	sub, err := syscall.UTF16PtrFromString(query)
	if err != nil {
		return ""
	}
	var ptr *uint16
	var length uint32
	ok, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(sub)),
		uintptr(unsafe.Pointer(&ptr)),
		uintptr(unsafe.Pointer(&length)),
	)
	if ok == 0 || length == 0 || ptr == nil {
		return ""
	}
	u16 := unsafe.Slice(ptr, length)
	return strings.TrimSpace(windows.UTF16ToString(u16))
}

// ExtractIconDataURL извлекает системную иконку .exe (или папки) в формате data:image/png;base64.
func ExtractIconDataURL(targetPath string) string {
	key := strings.ToLower(filepath.Clean(targetPath))
	if cached, ok := iconCache.Load(key); ok {
		return cached.(string)
	}

	p16, err := syscall.UTF16PtrFromString(targetPath)
	if err != nil {
		return ""
	}
	var shfi shFileInfo
	ret, _, _ := procSHGetFileInfo.Call(
		uintptr(unsafe.Pointer(p16)),
		0,
		uintptr(unsafe.Pointer(&shfi)),
		unsafe.Sizeof(shfi),
		shgfiIcon|shgfiSmallIcon,
	)
	if ret == 0 || shfi.hIcon == 0 {
		return ""
	}
	defer procDestroyIcon.Call(uintptr(shfi.hIcon))

	dataURL := hiconToPNGDataURL(shfi.hIcon)
	if dataURL != "" {
		iconCache.Store(key, dataURL)
	}
	return dataURL
}

func hiconToPNGDataURL(hIcon windows.Handle) string {
	var ii iconInfo
	if ok, _, _ := procGetIconInfo.Call(uintptr(hIcon), uintptr(unsafe.Pointer(&ii))); ok == 0 {
		return ""
	}
	if ii.hbmMask != 0 {
		defer procDeleteObject.Call(uintptr(ii.hbmMask))
	}
	if ii.hbmColor == 0 {
		return ""
	}
	defer procDeleteObject.Call(uintptr(ii.hbmColor))

	var bm bitmapObj
	if ret, _, _ := procGetObjectW.Call(uintptr(ii.hbmColor), unsafe.Sizeof(bm), uintptr(unsafe.Pointer(&bm))); ret == 0 {
		return ""
	}
	w, h := int(bm.bmWidth), int(bm.bmHeight)
	if w <= 0 || h <= 0 || w > 128 || h > 128 {
		return ""
	}

	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return ""
	}
	defer procReleaseDC.Call(0, hdc)

	bih := bitmapInfoHeader{
		biSize:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		biWidth:    int32(w),
		biHeight:   -int32(h), // top-down DIB
		biPlanes:   1,
		biBitCount: 32,
	}
	pixels := make([]byte, w*h*4)
	lines, _, _ := procGetDIBits.Call(
		hdc,
		uintptr(ii.hbmColor),
		0,
		uintptr(h),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bih)),
		0,
	)
	if lines == 0 {
		return ""
	}

	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 4
			b, g, r, a := pixels[i], pixels[i+1], pixels[i+2], pixels[i+3]
			img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: a})
		}
	}

	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(out.Bytes())
}
