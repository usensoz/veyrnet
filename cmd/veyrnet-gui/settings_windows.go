package main

import (
	"errors"
	"os"
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var shellNotify = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")
var windowAttribute = windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")

// notifyIconData mirrors NOTIFYICONDATAW for the tray registration.
type notifyIconData struct {
	size               uint32
	window             win.HWND
	id, flags, message uint32
	icon               win.HICON
	tip                [128]uint16
	state, stateMask   uint32
	info               [256]uint16
	version            uint32
	title              [64]uint16
	infoFlags          uint32
	guid               windows.GUID
	balloon            win.HICON
}

func setTray(window win.HWND, add bool) bool {
	var data notifyIconData
	data.size = uint32(unsafe.Sizeof(data))
	data.window, data.id = window, 1
	command := uintptr(2) // NIM_DELETE
	if add {
		icon, err := win.HINSTANCE(0).LoadIcon(win.IconResIdi(co.IDI_APPLICATION))
		if err != nil {
			return false
		}
		data.icon, data.flags, data.message = icon, 7, uint32(trayMessage)
		text, _ := windows.UTF16FromString("Veyrnet")
		copy(data.tip[:], text)
		command = 0 // NIM_ADD
	}
	result, _, _ := shellNotify.Call(command, uintptr(unsafe.Pointer(&data)))
	return result != 0
}

func (d *desktop) settings() {
	modal := ui.NewModal(d.window, ui.OptsModal().Title("Veyrnet settings").Size(ui.Dpi(374, 190)).ProcessDlgMsgs(true))
	toggle := func(text string, y int) *ui.CheckBox {
		return ui.NewCheckBox(modal, ui.OptsCheckBox().Text(text).Position(ui.Dpi(20, y)).Size(ui.Dpi(310, 22)))
	}
	tray := toggle("Minimize to the notification area", 20)
	dark := toggle("Dark appearance", 50)
	startup := toggle("Open at sign-in (prompts for elevation)", 80)
	save := ui.NewButton(modal, ui.OptsButton().Text("&Save").Position(ui.Dpi(238, 122)).Width(ui.DpiX(88)))
	modal.On().WmCreate(func(_ ui.WmCreate) int {
		tray.SetCheck(d.hideOnMinimize)
		dark.SetCheck(d.dark)
		startup.SetCheck(launchAtLogin())
		return 0
	})
	save.On().BnClicked(func() {
		if err := storePreferences(tray.IsChecked(), dark.IsChecked(), startup.IsChecked()); err != nil {
			modal.Hwnd().MessageBox(err.Error(), "Veyrnet settings", co.MB_ICONERROR)
			return
		}
		d.hideOnMinimize, d.dark = tray.IsChecked(), dark.IsChecked()
		d.applyTheme()
		_ = modal.Hwnd().PostMessage(co.WM_CLOSE, 0, 0)
	})
	modal.ShowModal()
}

func launchAtLogin() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue("Veyrnet")
	return err == nil
}

func storePreferences(tray, dark, startup bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err = k.SetDWordValue("MinimizeToTray", flag(tray)); err != nil {
		return err
	}
	if err = k.SetDWordValue("Dark", flag(dark)); err != nil {
		return err
	}
	run, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer run.Close()
	if !startup {
		err = run.DeleteValue("Veyrnet")
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return run.SetStringValue("Veyrnet", windows.EscapeArg(exe))
}

func flag(value bool) uint32 {
	if value {
		return 1
	}
	return 0
}

func (d *desktop) applyTheme() {
	if d.darkBrush == 0 {
		d.darkBrush, _ = win.CreateBrushIndirect(&win.LOGBRUSH{Style: co.BRS_SOLID, Color: 0x242424})
	}
	value := flag(d.dark)
	_, _, _ = windowAttribute.Call(uintptr(d.window.Hwnd()), 20, uintptr(unsafe.Pointer(&value)), 4)
	_ = d.window.Hwnd().RedrawWindow(nil, 0, co.RDW_INVALIDATE|co.RDW_ERASE|co.RDW_ALLCHILDREN)
}

func (d *desktop) color(event ui.WmCtlColor) win.HBRUSH {
	if d.dark && d.darkBrush != 0 {
		_, _ = event.Hdc().SetTextColor(win.COLORREF(0xf5f5f5))
		_, _ = event.Hdc().SetBkColor(win.COLORREF(0x242424))
		return d.darkBrush
	}
	return win.HBRUSH(d.window.Hwnd().DefWindowProc(event.Raw.Msg, event.Raw.WParam, event.Raw.LParam))
}

func (d *desktop) erase(event ui.WmEraseBkgnd) int {
	brush, _ := win.GetSysColorBrush(co.COLOR_BTNFACE)
	if d.dark && d.darkBrush != 0 {
		brush = d.darkBrush
	}
	rect, err := d.window.Hwnd().GetClientRect()
	if err != nil || event.Hdc().FillRect(&rect, brush) != nil {
		return 0
	}
	return 1
}
