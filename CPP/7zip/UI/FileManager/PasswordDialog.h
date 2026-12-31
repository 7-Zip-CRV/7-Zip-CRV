// PasswordDialog.h

#ifndef ZIP7_INC_PASSWORD_DIALOG_H
#define ZIP7_INC_PASSWORD_DIALOG_H

#include "../../../Windows/Control/Dialog.h"
#include "../../../Windows/Control/Edit.h"

#include "../Common/KeyFile.h"

#include "PasswordDialogRes.h"

class CPasswordDialog: public NWindows::NControl::CModalDialog
{
  NWindows::NControl::CEdit _passwordEdit;
  NWindows::NControl::CEdit _keyFileEdit;
  bool _keyFileWasShown;

  virtual void OnOK() Z7_override;
  virtual bool OnInit() Z7_override;
  virtual bool OnButtonClicked(unsigned buttonID, HWND buttonHWND) Z7_override;
  void SetTextSpec();
  void ReadControls();
  void MoveDlgControls(bool down);
  void UpdateKeyFileControls();
public:
  UString Password;
  bool ShowPassword;
  // filled in OnOK; Spec is empty when the key file is disabled and the
  // digest is calculated later by Apply().
  CKeyFileState KeyFile;

  CPasswordDialog(): ShowPassword(false), _keyFileWasShown(false) {}
  INT_PTR Create(HWND parentWindow = NULL) { return CModalDialog::Create(IDD_PASSWORD, parentWindow); }
};

#endif
