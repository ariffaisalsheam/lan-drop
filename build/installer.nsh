!ifndef BUILD_UNINSTALLER
  Var /GLOBAL isExistingUpdate
  Var /GLOBAL welcomeTitle
  Var /GLOBAL welcomeText
  Var /GLOBAL dirTextTop
  Var /GLOBAL finishTitle
  Var /GLOBAL finishText
  Var /GLOBAL confirmDialog
  Var /GLOBAL confirmLabel

  !define MUI_DIRECTORYPAGE_TEXT_TOP "$dirTextTop"

  !macro customInit
    StrCpy $isExistingUpdate "0"
    ${If} $hasPerUserInstallation == "1"
    ${OrIf} $hasPerMachineInstallation == "1"
      StrCpy $isExistingUpdate "1"
      StrCpy $welcomeTitle "Update ${PRODUCT_NAME} to ${VERSION}"
      StrCpy $welcomeText "An existing installation of ${PRODUCT_NAME} was detected on your computer.$\r$\n$\r$\nClick Next to update ${PRODUCT_NAME} to version ${VERSION}. Your shared files and settings will be preserved."
      StrCpy $dirTextTop "Setup will update ${PRODUCT_NAME} in the following folder. Click Next to continue."
      StrCpy $finishTitle "Completing the ${PRODUCT_NAME} Update"
      StrCpy $finishText "${PRODUCT_NAME} has been updated to version ${VERSION} on your computer.$\r$\n$\r$\nClick Finish to close Setup."
    ${Else}
      StrCpy $welcomeTitle "Welcome to ${PRODUCT_NAME} ${VERSION} Setup"
      StrCpy $welcomeText "Setup will guide you through the installation of ${PRODUCT_NAME} ${VERSION}.$\r$\n$\r$\nClick Next to continue."
      StrCpy $dirTextTop "Setup will install ${PRODUCT_NAME} in the following folder. To install in a different folder, click Browse and select another folder. Click Next to continue."
      StrCpy $finishTitle "Completing the ${PRODUCT_NAME} Setup"
      StrCpy $finishText "${PRODUCT_NAME} ${VERSION} has been installed on your computer.$\r$\n$\r$\nClick Finish to close Setup."
    ${EndIf}
  !macroend

  !macro customWelcomePage
    !define MUI_WELCOMEPAGE_TITLE "$welcomeTitle"
    !define MUI_WELCOMEPAGE_TEXT "$welcomeText"
    !define MUI_PAGE_CUSTOMFUNCTION_SHOW LanDropWelcomeShow
    !insertmacro MUI_PAGE_WELCOME
  !macroend

  !macro customPageAfterChangeDir
    PageEx custom
      PageCallbacks LanDropConfirmPageCreate LanDropConfirmPageLeave
    PageExEnd
  !macroend

  !macro customFinishPage
    !ifndef HIDE_RUN_AFTER_FINISH
      Function LanDropStartApp
        ${If} $isExistingUpdate == "1"
        ${OrIf} ${isUpdated}
          StrCpy $1 "--updated"
        ${Else}
          StrCpy $1 ""
        ${EndIf}
        ${StdUtils.ExecShellAsUser} $0 "$launchLink" "open" "$1"
      FunctionEnd

      !define MUI_FINISHPAGE_RUN
      !define MUI_FINISHPAGE_RUN_FUNCTION "LanDropStartApp"
    !endif
    !define MUI_FINISHPAGE_TITLE "$finishTitle"
    !define MUI_FINISHPAGE_TEXT "$finishText"
    !define MUI_PAGE_CUSTOMFUNCTION_SHOW LanDropFinishShow
    !insertmacro MUI_PAGE_FINISH
  !macroend

  !macro customHeader
    Function LanDropWelcomeShow
      ${If} $isExistingUpdate == "1"
        SendMessage $HWNDPARENT ${WM_SETTEXT} 0 "STR:${PRODUCT_NAME} ${VERSION} Update"
      ${EndIf}
    FunctionEnd

    Function LanDropConfirmPageCreate
      ${If} $isExistingUpdate == "1"
        SendMessage $HWNDPARENT ${WM_SETTEXT} 0 "STR:${PRODUCT_NAME} ${VERSION} Update"
        !insertmacro MUI_HEADER_TEXT "Ready to Update ${PRODUCT_NAME}" "Existing installation detected — update to version ${VERSION}"
        StrCpy $0 "${PRODUCT_NAME} will be updated to version ${VERSION} in:$\r$\n$INSTDIR$\r$\n$\r$\nYour shared files and settings will be preserved.$\r$\n$\r$\nClick Update to begin."
        StrCpy $1 "&Update"
      ${Else}
        !insertmacro MUI_HEADER_TEXT "Ready to Install ${PRODUCT_NAME}" "Confirm installation settings for version ${VERSION}"
        StrCpy $0 "${PRODUCT_NAME} ${VERSION} will be installed in:$\r$\n$INSTDIR$\r$\n$\r$\nClick Install to begin."
        StrCpy $1 "&Install"
      ${EndIf}

      nsDialogs::Create 1018
      Pop $confirmDialog
      ${If} $confirmDialog == error
        Abort
      ${EndIf}

      ${NSD_CreateLabel} 0u 10u 100% 100u "$0"
      Pop $confirmLabel

      GetDlgItem $2 $HWNDPARENT 1
      SendMessage $2 ${WM_SETTEXT} 0 "STR:$1"

      nsDialogs::Show
    FunctionEnd

    Function LanDropConfirmPageLeave
      ${If} $isExistingUpdate == "1"
        SendMessage $HWNDPARENT ${WM_SETTEXT} 0 "STR:${PRODUCT_NAME} ${VERSION} Update"
      ${EndIf}
    FunctionEnd

    Function LanDropFinishShow
      ${If} $isExistingUpdate == "1"
        SendMessage $HWNDPARENT ${WM_SETTEXT} 0 "STR:${PRODUCT_NAME} ${VERSION} Update"
      ${EndIf}
    FunctionEnd
  !macroend
!endif

!macro customInstall
  ${If} $isExistingUpdate == "1"
    SendMessage $HWNDPARENT ${WM_SETTEXT} 0 "STR:${PRODUCT_NAME} ${VERSION} Update"
    !insertmacro MUI_HEADER_TEXT "Updating ${PRODUCT_NAME}" "Please wait while ${PRODUCT_NAME} is being updated to ${VERSION}."
  ${EndIf}
  nsExec::ExecToLog 'icacls "$INSTDIR" /grant *S-1-15-2-1:(OI)(CI)(RX)'
!macroend
