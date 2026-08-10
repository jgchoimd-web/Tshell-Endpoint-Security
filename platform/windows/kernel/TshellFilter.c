/*
 * ============================================================================
 *  DESIGN SKELETON. NEVER COMPILED, NEVER SIGNED, NEVER LOADED, NEVER TESTED.
 * ============================================================================
 *
 *  This file exists to make the design in README.md concrete enough to review.
 *  It is NOT a working driver and must not be described as one:
 *
 *    - It has never been through the WDK build, so it may not even compile.
 *    - There is no signing certificate, so it cannot load on any 64-bit Windows.
 *    - There is no assigned Filter Manager altitude; the value below is a
 *      placeholder and using it would corrupt filter ordering.
 *    - It has had no Driver Verifier, SDV, or HLK exposure.
 *
 *  A defect in this code path is a bugcheck, not an exception. Treat every line
 *  as unreviewed until it has been through the checklist in README.md.
 *
 *  Deliberately omitted, because writing them untested would be worse than
 *  leaving them absent: the communication port security descriptor, the verdict
 *  cache, unload synchronisation, and the recovery bypass.
 */

#if 0 /* Guard: this file is not part of any build. */

#include <fltKernel.h>

/*
 * Placeholder. A real driver must use an altitude assigned by Microsoft in the
 * anti-virus range (320000-329999). Shipping an unassigned value is a defect.
 */
#define TSHELL_PLACEHOLDER_ALTITUDE L"320999"

/* Bounded wait for a user-mode verdict. A service that stops answering must
 * never be able to hang every file open on the machine. */
#define TSHELL_VERDICT_TIMEOUT_MS 2000

typedef struct _TSHELL_GLOBALS {
    PFLT_FILTER  Filter;
    PFLT_PORT    ServerPort;
    PFLT_PORT    ClientPort;
    /* Set from the registry so an operator can boot and repair a machine that
     * a fail-closed policy has denied into unusability. */
    BOOLEAN      BypassEnabled;
} TSHELL_GLOBALS;

static TSHELL_GLOBALS g_Tshell = { 0 };

/*
 * Pre-operation callback.
 *
 * Scoped to image activation rather than every IRP_MJ_CREATE. Fail-closed on
 * all creates would cover the paging path and system DLLs, where a single false
 * positive bugchecks the machine instead of blocking malware.
 */
FLT_PREOP_CALLBACK_STATUS
TshellPreAcquireForSection(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_    PCFLT_RELATED_OBJECTS FltObjects,
    _Out_   PVOID *CompletionContext
)
{
    NTSTATUS status;
    ULONG replyLength = 0;
    LARGE_INTEGER timeout;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (g_Tshell.BypassEnabled) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* No verdict channel means no decision is possible. Under the operator's
     * fail-closed policy that must deny, but denying image activation with no
     * service running would prevent boot, so the bypass above is the only safe
     * way to express this. Resolving that tension is a design decision that
     * must be made before this driver is built, not left to code review. */
    if (g_Tshell.ClientPort == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /*
     * A real implementation would, in this order:
     *   1. Consult a bounded verdict cache keyed on file identity plus a change
     *      marker (USN), never on a path, which an attacker can rename.
     *   2. On a miss, FltSendMessage the identity to the service with the
     *      timeout below, holding no locks across the wait.
     *   3. Populate the cache and answer.
     * Complex parsing never happens here; it happens in the service.
     */
    timeout.QuadPart = -(LONGLONG)TSHELL_VERDICT_TIMEOUT_MS * 10000;
    status = STATUS_TIMEOUT; /* placeholder for FltSendMessage(...) */
    UNREFERENCED_PARAMETER(replyLength);
    UNREFERENCED_PARAMETER(timeout);
    UNREFERENCED_PARAMETER(FltObjects);

    if (status == STATUS_TIMEOUT) {
        /* Operator policy decides this branch. See README.md: on Windows this
         * is far more dangerous than the Linux equivalent. */
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    Data->IoStatus.Status = STATUS_VIRUS_INFECTED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

CONST FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, TshellPreAcquireForSection, NULL },
    { IRP_MJ_OPERATION_END }
};

NTSTATUS
TshellUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    /* Real unload must close ports and drain in-flight decisions before
     * FltUnregisterFilter, or a pending message completes into freed memory. */
    if (g_Tshell.Filter != NULL) {
        FltUnregisterFilter(g_Tshell.Filter);
        g_Tshell.Filter = NULL;
    }
    return STATUS_SUCCESS;
}

CONST FLT_REGISTRATION g_FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_Callbacks,
    TshellUnload,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    /* A real DriverEntry also reads the bypass value, creates the
     * communication port with a restrictive security descriptor that admits
     * only the service account, and starts filtering last. */
    return FltRegisterFilter(DriverObject, &g_FilterRegistration, &g_Tshell.Filter);
}

#endif /* Guard */
