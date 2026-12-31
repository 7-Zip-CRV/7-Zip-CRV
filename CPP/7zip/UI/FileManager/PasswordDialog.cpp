// PasswordDialog.cpp

#include "StdAfx.h"

#include "../Common/KeyFile.h"

#include "../Explorer/MyMessages.h"

#include "BrowseDialog.h"
#include "PasswordDialog.h"

#ifdef Z7_LANG
#include "LangUtils.h"
#endif

#ifdef Z7_LANG
static const UInt32 kLangIDs[] =
{
  IDT_PASSWORD_ENTER,
  IDX_PASSWORD_SHOW,
  IDX_PASSWORD_KEYFILE,
  IDT_PASSWORD_KEYFILE
};
#endif

void CPasswordDialog::ReadControls()
{
  _passwordEdit.GetText(Password);
  ShowPassword = IsButtonCheckedBool(IDX_PASSWORD_SHOW);
  KeyFile.Spec.Empty();
  KeyFile.DigestValid = false;
  if (IsButtonCheckedBool(IDX_PASSWORD_KEYFILE))
  {
    _keyFileEdit.GetText(KeyFile.Spec);
    KeyFile.Spec.Trim();
  }
}

void CPasswordDialog::SetTextSpec()
{
  _passwordEdit.SetPasswordChar(ShowPassword ? 0: TEXT('*'));
  _passwordEdit.SetText(Password);
}

void CPasswordDialog::MoveDlgControls(bool down)
{
  // the OK/Cancel buttons are moved down when the key file box is expanded.
  static const UINT items[] =
  {
    IDOK, IDCANCEL
  };
  RECT d = { 0, 0, 0, 20 }; // 20 dialog units height delta
  MapRect(&d);
  for (unsigned i = 0; i < Z7_ARRAY_SIZE(items); i++)
  {
    const HWND item = GetItem(items[i]);
    if (!item)
      continue;
    RECT r;
    if (!::GetWindowRect(item, &r))
      continue;
    POINT p = { r.left, r.top };
    ::ScreenToClient(*this, &p);
    ::SetWindowPos(item, NULL, p.x, p.y + (down ? d.bottom : -(LONG)d.bottom),
        0, 0, SWP_NOSIZE | SWP_NOZORDER);
  }
}

void CPasswordDialog::UpdateKeyFileControls()
{
  const bool useKeyFile = IsButtonCheckedBool(IDX_PASSWORD_KEYFILE);
  ShowItem_Bool(IDT_PASSWORD_KEYFILE, useKeyFile);
  ShowItem_Bool(IDE_PASSWORD_KEYFILE, useKeyFile);
  ShowItem_Bool(IDB_PASSWORD_KEYFILE, useKeyFile);
  // the dialog is enlarged only when the key file box is shown
  if (useKeyFile != _keyFileWasShown)
  {
    MoveDlgControls(useKeyFile);
    RECT r;
    GetWindowRect(&r);
    RECT d = { 0, 0, 0, 20 }; // 20 dialog units height delta
    MapRect(&d);
    ::SetWindowPos(*this, NULL, 0, 0,
        r.right - r.left,
        r.bottom - r.top + (useKeyFile ? (LONG)d.bottom : -(LONG)d.bottom),
        SWP_NOMOVE | SWP_NOZORDER);
  }
  _keyFileWasShown = useKeyFile;
}

bool CPasswordDialog::OnInit()
{
  #ifdef Z7_LANG
  LangSetWindowText(*this, IDD_PASSWORD);
  LangSetDlgItems(*this, kLangIDs, Z7_ARRAY_SIZE(kLangIDs));
  #endif
  _passwordEdit.Attach(GetItem(IDE_PASSWORD_PASSWORD));
  _keyFileEdit.Attach(GetItem(IDE_PASSWORD_KEYFILE));
  CheckButton(IDX_PASSWORD_SHOW, ShowPassword);
  CheckButton(IDX_PASSWORD_KEYFILE, !KeyFile.Spec.IsEmpty());
  _keyFileEdit.SetText(KeyFile.Spec);
  UpdateKeyFileControls();
  SetTextSpec();
  return CModalDialog::OnInit();
}

bool CPasswordDialog::OnButtonClicked(unsigned buttonID, HWND buttonHWND)
{
  switch (buttonID)
  {
    case IDX_PASSWORD_SHOW:
    {
      ReadControls();
      SetTextSpec();
      return true;
    }
    case IDX_PASSWORD_KEYFILE:
    {
      UpdateKeyFileControls();
      return true;
    }
    case IDB_PASSWORD_KEYFILE:
    {
      UString path;
      _keyFileEdit.GetText(path);
      path.Trim();
      CBrowseInfo bi;
      CObjectVector<CBrowseFilterInfo> filters;
      CBrowseFilterInfo &f = filters.AddNew();
      f.Masks.Add(UString("*"));
      f.Description = "*";
      bi.hwndOwner = *this;
      bi.FilePath = path;
      if (bi.BrowseForFile(filters))
        _keyFileEdit.SetText(bi.FilePath);
      return true;
    }
  }
  return CDialog::OnButtonClicked(buttonID, buttonHWND);
}

void CPasswordDialog::OnOK()
{
  ReadControls();
  if (IsButtonCheckedBool(IDX_PASSWORD_KEYFILE))
  {
    // only check that the file is readable here; the digest is computed
    // later by CKeyFileState::Apply() in the archive worker thread.
    if (KeyFile.Spec.IsEmpty() || !KeyFile_IsReadable(KeyFile.Spec))
    {
      ShowErrorMessageHwndRes(*this, IDS_PASSWORD_KEYFILE_INVALID);
      return;
    }
  }
  CModalDialog::OnOK();
}
