package dev.spark;

import com.sun.jna.Pointer;
import com.sun.jna.ptr.ByteByReference;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import com.sun.jna.win32.StdCallLibrary;

/**
 * NtDll JNA interface — Windows NT native APIs.
 * 
 * Reconstructed from Minesweep.jar (Sparkл class).
 * Loaded via: Native.load("ntdll", Sparkл.class)
 */
public interface Sparkл extends StdCallLibrary {

    /**
     * Enable or disable a privilege in the current process.
     * Lower-level alternative to AdjustTokenPrivileges.
     * 
     * @param privilege The privilege number (e.g., 20 for SeDebugPrivilege)
     * @param enable 1 to enable, 0 to disable
     * @param currentThread 1 for current thread, 0 for current process
     * @param previousValue Receives the previous state
     */
    int RtlAdjustPrivilege(
            int privilege,
            byte enable,
            byte currentThread,
            ByteByReference previousValue
    );

    /**
     * Open the token of a process.
     * NT native equivalent of OpenProcessToken.
     */
    int NtOpenProcessToken(
            Pointer ProcessHandle,
            int DesiredAccess,
            PointerByReference TokenHandle
    );

    /**
     * Get the Windows version information.
     */
    int RtlGetVersion(Pointer versionInfo);

    /**
     * Query information about a process.
     * Used to get process basic information, PEB address, etc.
     */
    int NtQueryInformationProcess(
            Pointer ProcessHandle,
            int ProcessInformationClass,
            Pointer ProcessInformation,
            int ProcessInformationLength,
            IntByReference ReturnLength
    );

    /**
     * Suspend all threads in a process.
     * Used to freeze processes (e.g., to unlock files for encryption).
     */
    int NtSuspendProcess(Pointer ProcessHandle);

    /**
     * Resume all threads in a suspended process.
     */
    int NtResumeProcess(Pointer ProcessHandle);

    /**
     * Get the required buffer size for RtlCompressBuffer.
     */
    int RtlGetCompressionWorkSpaceSize(
            short CompressionFormat,
            IntByReference CompressBufferWorkSpaceSize,
            IntByReference CompressFragmentWorkSpaceSize
    );

    /**
     * Compress a buffer using NTFS compression.
     */
    int RtlCompressBuffer(
            short CompressionFormat,
            Pointer UncompressedBuffer,
            int UncompressedBufferSize,
            Pointer CompressedBuffer,
            int CompressedBufferSize,
            int UncompressedChunkSize,
            IntByReference FinalCompressedSize,
            Pointer WorkSpace
    );

    /**
     * Delay execution for a specified time.
     * NT native alternative to Sleep().
     */
    int NtDelayExecution(boolean Alertable, long[] DelayInterval);

    /**
     * Remove the debug object from a process.
     * Anti-debug technique.
     */
    int NtRemoveProcessDebug(Pointer ProcessHandle, Pointer DebugObjectHandle);

    /**
     * Duplicate an object handle between processes.
     */
    int NtDuplicateObject(
            Pointer SourceProcessHandle,
            Pointer SourceHandle,
            Pointer TargetProcessHandle,
            PointerByReference TargetHandle,
            int DesiredAccess,
            int HandleAttributes,
            int Options
    );

    /**
     * Close a handle.
     */
    int NtClose(Pointer Handle);

    /**
     * Set the debug object for the current thread.
     */
    void DbgUiSetThreadDebugObject(Pointer DebugObjectHandle);

    /**
     * Acquire the PEB (Process Environment Block) lock.
     */
    void RtlAcquirePebLock();

    /**
     * Release the PEB lock.
     */
    void RtlReleasePebLock();

    /**
     * Enumerate loaded modules in the current process.
     */
    void LdrEnumerateLoadedModules(int Reserved, Callback callback, Pointer Context);
}
