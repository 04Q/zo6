package dev.spark;

import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;

/**
 * Advapi32 JNA interface — Windows security and privilege APIs.
 * 
 * Reconstructed from Minesweep.jar (Sparkǎ class).
 * Loaded via: Native.load("advapi32", Sparkǎ.class, W32APIOptions.UNICODE_OPTIONS)
 */
public interface Sparkǎ extends StdCallLibrary {
    
    /**
     * Duplicate an access token.
     * Used to create an impersonation token from a process token.
     */
    boolean DuplicateToken(
            Pointer ExistingTokenHandle,
            int ImpersonationLevel,
            PointerByReference DuplicateTokenHandle
    );

    /**
     * Impersonate a logged-on user.
     * After this call, the current thread runs with the token's security context.
     */
    boolean ImpersonateLoggedOnUser(Pointer TokenHandle);

    /**
     * Revert to the original security context.
     * Must be called after impersonation is no longer needed.
     */
    boolean RevertToSelf();

    /**
     * Open the access token associated with a process.
     * Required to duplicate the token for impersonation.
     */
    boolean OpenProcessToken(
            Pointer ProcessHandle,
            int DesiredAccess,
            PointerByReference TokenHandle
    );

    /**
     * Retrieve information about an access token.
     * Used to check token elevation, session ID, etc.
     */
    boolean GetTokenInformation(
            Pointer TokenHandle,
            int TokenInformationClass,
            Pointer TokenInformation,
            int TokenInformationLength,
            IntByReference ReturnLength
    );

    /**
     * Look up the LUID for a privilege name.
     * Used to enable SeDebugPrivilege before opening SYSTEM processes.
     */
    boolean LookupPrivilegeValueW(
            String lpSystemName,
            String lpName,
            LUID lpLuid
    );

    /**
     * Enable or disable privileges in an access token.
     * Used to enable SeDebugPrivilege.
     */
    boolean AdjustTokenPrivileges(
            Pointer TokenHandle,
            boolean DisableAll,
            TOKEN_PRIVILEGES NewState,
            int BufferLength,
            Pointer PreviousState,
            Pointer ReturnLength
    );

    // Registry APIs (used for config extraction)
    int RegOpenKeyExW(Pointer hKey, String lpSubKey, int ulOptions, int samDesired, PointerByReference phkResult);
    int RegCloseKey(Pointer hKey);
    int RegEnumValueW(Pointer hKey, int dwIndex, char[] lpValueName, IntByReference lpcchValueName, Pointer lpReserved, IntByReference lpType, byte[] lpData, IntByReference lpcbData);
    int RegQueryValueExW(Pointer hKey, String lpValueName, Pointer lpReserved, IntByReference lpType, byte[] lpData, IntByReference lpcbData);
}
