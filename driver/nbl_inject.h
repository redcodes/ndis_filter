/*++

Module Name:

    nbl_inject.h

Abstract:

    Reusable NDIS 6.0 NBL deep-cloning, buffer wrapping, and bidirectional
    (Send / Sync Receive / Async DPC Receive) injection module.

--*/

#ifndef _NBL_INJECT_H_
#define _NBL_INJECT_H_

typedef enum _NBL_CLONE_OOB_MODE
{
    NblCloneOobNone = 0,
    NblCloneOobSend,
    NblCloneOobReceive
} NBL_CLONE_OOB_MODE;

typedef struct _NBL_INJECTOR
{
    NDIS_HANDLE         FilterHandle;
    NDIS_HANDLE         NblPool;
    NDIS_HANDLE         NbPool;
    ULONG               PoolTag;
    BOOLEAN             LockInitialized;

    volatile LONG       Running;            // 1 = Running, 0 = Paused/Pausing
    volatile LONG       PendingSends;       // In-flight owned send NBLs
    volatile LONG       PendingReceives;    // Queued or indicated owned receive NBLs

    NDIS_SPIN_LOCK      RxLock;
    KDPC                RxDpc;
    PNET_BUFFER_LIST    RxHead;
    PNET_BUFFER_LIST    RxTail;
    ULONG               RxCount;
} NBL_INJECTOR, *PNBL_INJECTOR;

//
// Lifecycle APIs
//
NDIS_STATUS
NblInjectorInit(
    OUT PNBL_INJECTOR   Inj,
    IN  NDIS_HANDLE     FilterHandle,
    IN  ULONG           PoolTag
    );

VOID
NblInjectorSetRunning(
    IN OUT PNBL_INJECTOR Inj,
    IN     BOOLEAN       Running
    );

VOID
NblInjectorPauseAndDrain(
    IN OUT PNBL_INJECTOR Inj
    );

VOID
NblInjectorDestroy(
    IN OUT PNBL_INJECTOR Inj
    );

//
// Copy / Create / Deep-Clone / Free APIs
//
BOOLEAN
NblCopyNbToBuffer(
    IN  PNET_BUFFER     Nb,
    OUT PUCHAR          DstBuf,
    IN  ULONG           DataLen
    );

PNET_BUFFER_LIST
NblWrapOwnedBuffer(
    IN PNBL_INJECTOR    Inj,
    IN PUCHAR           OwnedBuf,
    IN ULONG            DataLen
    );

PNET_BUFFER_LIST
NblCreateFromBuffer(
    IN PNBL_INJECTOR    Inj,
    IN const UCHAR     *Data,
    IN ULONG            DataLen
    );

PNET_BUFFER_LIST
NblCloneDeep(
    IN PNBL_INJECTOR        Inj,
    IN PNET_BUFFER_LIST     OrigNbl,
    IN NBL_CLONE_OOB_MODE   OobMode,
    IN BOOLEAN              AttachParent
    );

VOID
NblFreeDeep(
    IN PNET_BUFFER_LIST Nbl
    );

VOID
NblFreeDeepChain(
    IN PNET_BUFFER_LIST NblList
    );

static __inline BOOLEAN
NblIsOwned(
    IN const NBL_INJECTOR     *Inj,
    IN const NET_BUFFER_LIST  *Nbl
    )
{
    return (Nbl->SourceHandle == Inj->FilterHandle) ? TRUE : FALSE;
}

static __inline BOOLEAN
NblInjectorIsReady(
    IN const NBL_INJECTOR *Inj
    )
{
    return (Inj != NULL && Inj->NblPool != NULL && Inj->NbPool != NULL) ? TRUE : FALSE;
}

//
// Injection APIs
//
BOOLEAN
NblInjectSendChain(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Head,
    IN     ULONG            Count,
    IN     NDIS_PORT_NUMBER PortNumber,
    IN     ULONG            SendFlags
    );

BOOLEAN
NblInjectSend(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Nbl,
    IN     NDIS_PORT_NUMBER PortNumber,
    IN     ULONG            SendFlags
    );

BOOLEAN
NblInjectReceiveSyncChain(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Head,
    IN     ULONG            Count,
    IN     NDIS_PORT_NUMBER PortNumber,
    IN     ULONG            ReceiveFlags
    );

BOOLEAN
NblInjectReceiveAsyncChain(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Head,
    IN     PNET_BUFFER_LIST Tail,
    IN     ULONG            Count,
    IN     BOOLEAN          DispatchLevel
    );

BOOLEAN
NblInjectReceiveAsync(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Nbl,
    IN     BOOLEAN          DispatchLevel
    );

//
// SendComplete / Return splitting APIs
//
PNET_BUFFER_LIST
NblInjectorSplitSendComplete(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST NblList,
    OUT    PULONG           PassthroughCompleteCount
    );

PNET_BUFFER_LIST
NblInjectorSplitReturn(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST NblList,
    OUT    PULONG           PassDownCount
    );

#endif // _NBL_INJECT_H_
