/*++

Module Name:

    nbl_inject.c

Abstract:

    Reusable NDIS 6.0 NBL deep-cloning, buffer wrapping, and bidirectional
    (Send / Sync Receive / Async DPC Receive) injection module.

--*/

#include "precomp.h"

#define __FILENUMBER    'NBLI'

static KDEFERRED_ROUTINE NblRxInjectDpcRoutine;

//
// Lifecycle APIs
//
NDIS_STATUS
NblInjectorInit(
    OUT PNBL_INJECTOR   Inj,
    IN  NDIS_HANDLE     FilterHandle,
    IN  ULONG           PoolTag
    )
{
    NET_BUFFER_LIST_POOL_PARAMETERS NblPoolParams;
    NET_BUFFER_POOL_PARAMETERS      NbPoolParams;

    NdisZeroMemory(Inj, sizeof(*Inj));
    Inj->FilterHandle = FilterHandle;
    Inj->PoolTag = PoolTag;

    NdisZeroMemory(&NblPoolParams, sizeof(NblPoolParams));
    NblPoolParams.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    NblPoolParams.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    NblPoolParams.Header.Size = sizeof(NET_BUFFER_LIST_POOL_PARAMETERS);
    NblPoolParams.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    NblPoolParams.fAllocateNetBuffer = FALSE;
    NblPoolParams.ContextSize = 0;
    NblPoolParams.PoolTag = PoolTag;
    NblPoolParams.DataSize = 0;

    Inj->NblPool = NdisAllocateNetBufferListPool(FilterHandle, &NblPoolParams);
    if (Inj->NblPool == NULL)
    {
        return NDIS_STATUS_RESOURCES;
    }

    NdisZeroMemory(&NbPoolParams, sizeof(NbPoolParams));
    NbPoolParams.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    NbPoolParams.Header.Revision = NET_BUFFER_POOL_PARAMETERS_REVISION_1;
    NbPoolParams.Header.Size = sizeof(NET_BUFFER_POOL_PARAMETERS);
    NbPoolParams.PoolTag = PoolTag;
    NbPoolParams.DataSize = 0;

    Inj->NbPool = NdisAllocateNetBufferPool(FilterHandle, &NbPoolParams);
    if (Inj->NbPool == NULL)
    {
        NdisFreeNetBufferListPool(Inj->NblPool);
        Inj->NblPool = NULL;
        return NDIS_STATUS_RESOURCES;
    }

    NdisAllocateSpinLock(&Inj->RxLock);
    Inj->LockInitialized = TRUE;
    KeInitializeDpc(&Inj->RxDpc, NblRxInjectDpcRoutine, Inj);

    return NDIS_STATUS_SUCCESS;
}

VOID
NblInjectorSetRunning(
    IN OUT PNBL_INJECTOR Inj,
    IN     BOOLEAN       Running
    )
{
    InterlockedExchange(&Inj->Running, Running ? 1 : 0);
}

VOID
NblInjectorPauseAndDrain(
    IN OUT PNBL_INJECTOR Inj
    )
{
    PNET_BUFFER_LIST Curr;

    // 1. Stop new send/receive injections (full memory barrier)
    InterlockedExchange(&Inj->Running, 0);

    // 2. Ensure all queued/running receive inject DPCs have finished
    KeFlushQueuedDpcs();

    // 3. Drain any leftover NBLs still queued for receive injection
    NdisAcquireSpinLock(&Inj->RxLock);
    Curr = Inj->RxHead;
    Inj->RxHead = NULL;
    Inj->RxTail = NULL;
    Inj->RxCount = 0;
    NdisReleaseSpinLock(&Inj->RxLock);

    while (Curr != NULL)
    {
        PNET_BUFFER_LIST Next = NET_BUFFER_LIST_NEXT_NBL(Curr);
        NET_BUFFER_LIST_NEXT_NBL(Curr) = NULL;
        NblFreeDeep(Curr);
        InterlockedDecrement(&Inj->PendingReceives);
        Curr = Next;
    }

    // 4. Wait until lower miniport and upper protocols return all in-flight owned NBLs
    while ((InterlockedCompareExchange(&Inj->PendingSends, 0, 0) != 0) ||
           (InterlockedCompareExchange(&Inj->PendingReceives, 0, 0) != 0))
    {
        NdisMSleep(10000);
    }
}

VOID
NblInjectorDestroy(
    IN OUT PNBL_INJECTOR Inj
    )
{
    if (Inj->LockInitialized)
    {
        NdisFreeSpinLock(&Inj->RxLock);
        Inj->LockInitialized = FALSE;
    }

    if (Inj->NbPool != NULL)
    {
        NdisFreeNetBufferPool(Inj->NbPool);
        Inj->NbPool = NULL;
    }

    if (Inj->NblPool != NULL)
    {
        NdisFreeNetBufferListPool(Inj->NblPool);
        Inj->NblPool = NULL;
    }
}

//
// Copy / Create / Deep-Clone / Free APIs
//
BOOLEAN
NblCopyNbToBuffer(
    IN  PNET_BUFFER     Nb,
    OUT PUCHAR          DstBuf,
    IN  ULONG           DataLen
    )
{
    PMDL    CurrMdl;
    ULONG   MdlOffset;
    ULONG   Remaining = DataLen;
    PUCHAR  DstPtr = DstBuf;

    CurrMdl = NET_BUFFER_CURRENT_MDL(Nb);
    MdlOffset = NET_BUFFER_CURRENT_MDL_OFFSET(Nb);

    while (Remaining > 0 && CurrMdl != NULL)
    {
        ULONG   MdlByteCount = MmGetMdlByteCount(CurrMdl);
        PUCHAR  SrcPtr;
        ULONG   Avail;
        ULONG   ToCopy;

        if (MdlOffset >= MdlByteCount)
        {
            MdlOffset -= MdlByteCount;
            CurrMdl = NDIS_MDL_LINKAGE(CurrMdl);
            continue;
        }

        SrcPtr = (PUCHAR)MmGetSystemAddressForMdlSafe(CurrMdl, NormalPagePriority);
        if (SrcPtr == NULL)
        {
            return FALSE;
        }

        Avail = MdlByteCount - MdlOffset;
        ToCopy = (Remaining < Avail) ? Remaining : Avail;

        NdisMoveMemory(DstPtr, SrcPtr + MdlOffset, ToCopy);
        DstPtr += ToCopy;
        Remaining -= ToCopy;
        MdlOffset = 0;

        CurrMdl = NDIS_MDL_LINKAGE(CurrMdl);
    }

    return (Remaining == 0) ? TRUE : FALSE;
}

PNET_BUFFER_LIST
NblWrapOwnedBuffer(
    IN PNBL_INJECTOR    Inj,
    IN PUCHAR           OwnedBuf,
    IN ULONG            DataLen
    )
{
    PMDL                Mdl;
    PNET_BUFFER         Nb;
    PNET_BUFFER_LIST    Nbl;

    if (!NblInjectorIsReady(Inj) || OwnedBuf == NULL || DataLen == 0)
    {
        return NULL;
    }

    Mdl = NdisAllocateMdl(Inj->FilterHandle, OwnedBuf, DataLen);
    if (Mdl == NULL)
    {
        return NULL;
    }

    Nb = NdisAllocateNetBuffer(Inj->NbPool, Mdl, 0, DataLen);
    if (Nb == NULL)
    {
        NdisFreeMdl(Mdl);
        return NULL;
    }

    Nbl = NdisAllocateNetBufferList(Inj->NblPool, 0, 0);
    if (Nbl == NULL)
    {
        NdisFreeNetBuffer(Nb);
        NdisFreeMdl(Mdl);
        return NULL;
    }

    NET_BUFFER_NEXT_NB(Nb) = NULL;
    NET_BUFFER_LIST_FIRST_NB(Nbl) = Nb;
    NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
    NET_BUFFER_LIST_STATUS(Nbl) = NDIS_STATUS_SUCCESS;
    Nbl->SourceHandle = Inj->FilterHandle;
    Nbl->ParentNetBufferList = NULL;

    return Nbl;
}

PNET_BUFFER_LIST
NblCreateFromBuffer(
    IN PNBL_INJECTOR    Inj,
    IN const UCHAR     *Data,
    IN ULONG            DataLen
    )
{
    PUCHAR              Buf;
    PNET_BUFFER_LIST    Nbl;

    if (!NblInjectorIsReady(Inj) || Data == NULL || DataLen == 0)
    {
        return NULL;
    }

    Buf = (PUCHAR)NdisAllocateMemoryWithTagPriority(
                      Inj->FilterHandle,
                      DataLen,
                      Inj->PoolTag,
                      NormalPoolPriority);
    if (Buf == NULL)
    {
        return NULL;
    }

    NdisMoveMemory(Buf, Data, DataLen);

    Nbl = NblWrapOwnedBuffer(Inj, Buf, DataLen);
    if (Nbl == NULL)
    {
        NdisFreeMemory(Buf, 0, 0);
        return NULL;
    }

    return Nbl;
}

PNET_BUFFER_LIST
NblCloneDeep(
    IN PNBL_INJECTOR        Inj,
    IN PNET_BUFFER_LIST     OrigNbl,
    IN NBL_CLONE_OOB_MODE   OobMode,
    IN BOOLEAN              AttachParent
    )
{
    PNET_BUFFER_LIST    CloneNbl;
    PNET_BUFFER         SrcNb;
    PNET_BUFFER         FirstNb = NULL;
    PNET_BUFFER         LastNb = NULL;

    if (!NblInjectorIsReady(Inj) || OrigNbl == NULL)
    {
        return NULL;
    }

    CloneNbl = NdisAllocateNetBufferList(Inj->NblPool, 0, 0);
    if (CloneNbl == NULL)
    {
        return NULL;
    }

    NET_BUFFER_LIST_FIRST_NB(CloneNbl) = NULL;
    NET_BUFFER_LIST_NEXT_NBL(CloneNbl) = NULL;
    NET_BUFFER_LIST_STATUS(CloneNbl) = NDIS_STATUS_SUCCESS;
    CloneNbl->SourceHandle = Inj->FilterHandle;
    CloneNbl->ParentNetBufferList = AttachParent ? OrigNbl : NULL;

    for (SrcNb = NET_BUFFER_LIST_FIRST_NB(OrigNbl); SrcNb != NULL; SrcNb = NET_BUFFER_NEXT_NB(SrcNb))
    {
        ULONG       DataLen = NET_BUFFER_DATA_LENGTH(SrcNb);
        PUCHAR      Buf;
        PMDL        Mdl;
        PNET_BUFFER NewNb;

        if (DataLen == 0)
        {
            goto FailCleanup;
        }

        Buf = (PUCHAR)NdisAllocateMemoryWithTagPriority(
                          Inj->FilterHandle,
                          DataLen,
                          Inj->PoolTag,
                          NormalPoolPriority);
        if (Buf == NULL)
        {
            goto FailCleanup;
        }

        if (!NblCopyNbToBuffer(SrcNb, Buf, DataLen))
        {
            NdisFreeMemory(Buf, 0, 0);
            goto FailCleanup;
        }

        Mdl = NdisAllocateMdl(Inj->FilterHandle, Buf, DataLen);
        if (Mdl == NULL)
        {
            NdisFreeMemory(Buf, 0, 0);
            goto FailCleanup;
        }

        NewNb = NdisAllocateNetBuffer(Inj->NbPool, Mdl, 0, DataLen);
        if (NewNb == NULL)
        {
            NdisFreeMdl(Mdl);
            NdisFreeMemory(Buf, 0, 0);
            goto FailCleanup;
        }

        NET_BUFFER_NEXT_NB(NewNb) = NULL;
        if (FirstNb == NULL)
        {
            FirstNb = NewNb;
        }
        else
        {
            NET_BUFFER_NEXT_NB(LastNb) = NewNb;
        }
        LastNb = NewNb;
    }

    if (FirstNb == NULL)
    {
        goto FailCleanup;
    }

    NET_BUFFER_LIST_FIRST_NB(CloneNbl) = FirstNb;

    if (OobMode == NblCloneOobSend)
    {
        NdisCopySendNetBufferListInfo(CloneNbl, OrigNbl);
    }
    else if (OobMode == NblCloneOobReceive)
    {
        NdisCopyReceiveNetBufferListInfo(CloneNbl, OrigNbl);
    }

    return CloneNbl;

FailCleanup:
    NET_BUFFER_LIST_FIRST_NB(CloneNbl) = FirstNb;
    NblFreeDeep(CloneNbl);
    return NULL;
}

VOID
NblFreeDeep(
    IN PNET_BUFFER_LIST Nbl
    )
{
    PNET_BUFFER CurrNb;

    CurrNb = NET_BUFFER_LIST_FIRST_NB(Nbl);
    while (CurrNb != NULL)
    {
        PNET_BUFFER NextNb = NET_BUFFER_NEXT_NB(CurrNb);
        PMDL        CurrMdl = NET_BUFFER_FIRST_MDL(CurrNb);

        while (CurrMdl != NULL)
        {
            PMDL    NextMdl = NDIS_MDL_LINKAGE(CurrMdl);
            PVOID   Buf = MmGetMdlVirtualAddress(CurrMdl);

            NdisFreeMdl(CurrMdl);
            if (Buf != NULL)
            {
                NdisFreeMemory(Buf, 0, 0);
            }
            CurrMdl = NextMdl;
        }

        NdisFreeNetBuffer(CurrNb);
        CurrNb = NextNb;
    }

    NET_BUFFER_LIST_FIRST_NB(Nbl) = NULL;
    NdisFreeNetBufferList(Nbl);
}

VOID
NblFreeDeepChain(
    IN PNET_BUFFER_LIST NblList
    )
{
    while (NblList != NULL)
    {
        PNET_BUFFER_LIST Next = NET_BUFFER_LIST_NEXT_NBL(NblList);
        NET_BUFFER_LIST_NEXT_NBL(NblList) = NULL;
        NblFreeDeep(NblList);
        NblList = Next;
    }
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
    )
{
    if (Head == NULL || Count == 0)
    {
        return FALSE;
    }

    // Increment before checking Running so PauseAndDrain cannot miss in-flight sends
    InterlockedExchangeAdd(&Inj->PendingSends, (LONG)Count);
    if (InterlockedCompareExchange(&Inj->Running, 0, 0) == 0)
    {
        InterlockedExchangeAdd(&Inj->PendingSends, -(LONG)Count);
        return FALSE;
    }

    NdisFSendNetBufferLists(Inj->FilterHandle, Head, PortNumber, SendFlags);
    return TRUE;
}

BOOLEAN
NblInjectSend(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Nbl,
    IN     NDIS_PORT_NUMBER PortNumber,
    IN     ULONG            SendFlags
    )
{
    if (Nbl == NULL)
    {
        return FALSE;
    }

    NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
    return NblInjectSendChain(Inj, Nbl, 1, PortNumber, SendFlags);
}

BOOLEAN
NblInjectReceiveSyncChain(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Head,
    IN     ULONG            Count,
    IN     NDIS_PORT_NUMBER PortNumber,
    IN     ULONG            ReceiveFlags
    )
{
    ULONG CleanFlags;

    if (Head == NULL || Count == 0)
    {
        return FALSE;
    }

    // Owned cloned NBLs must always be returned asynchronously via FilterReturnNetBufferLists
    CleanFlags = ReceiveFlags & ~NDIS_RECEIVE_FLAGS_RESOURCES;

    InterlockedExchangeAdd(&Inj->PendingReceives, (LONG)Count);
    if (InterlockedCompareExchange(&Inj->Running, 0, 0) == 0)
    {
        InterlockedExchangeAdd(&Inj->PendingReceives, -(LONG)Count);
        return FALSE;
    }

    NdisFIndicateReceiveNetBufferLists(Inj->FilterHandle, Head, PortNumber, Count, CleanFlags);
    return TRUE;
}

BOOLEAN
NblInjectReceiveAsyncChain(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Head,
    IN     PNET_BUFFER_LIST Tail,
    IN     ULONG            Count,
    IN     BOOLEAN          DispatchLevel
    )
{
    PNET_BUFFER_LIST Curr;

    if (Head == NULL || Tail == NULL || Count == 0)
    {
        return FALSE;
    }

    InterlockedExchangeAdd(&Inj->PendingReceives, (LONG)Count);
    if (InterlockedCompareExchange(&Inj->Running, 0, 0) == 0)
    {
        InterlockedExchangeAdd(&Inj->PendingReceives, -(LONG)Count);
        return FALSE;
    }

    // Ensure software checksum verification and clean chain termination
    NET_BUFFER_LIST_NEXT_NBL(Tail) = NULL;
    for (Curr = Head; Curr != NULL; Curr = NET_BUFFER_LIST_NEXT_NBL(Curr))
    {
        NET_BUFFER_LIST_INFO(Curr, TcpIpChecksumNetBufferListInfo) = NULL;
    }

    if (DispatchLevel)
    {
        NdisDprAcquireSpinLock(&Inj->RxLock);
    }
    else
    {
        NdisAcquireSpinLock(&Inj->RxLock);
    }

    if (Inj->RxHead == NULL)
    {
        Inj->RxHead = Head;
    }
    else
    {
        NET_BUFFER_LIST_NEXT_NBL(Inj->RxTail) = Head;
    }
    Inj->RxTail = Tail;
    Inj->RxCount += Count;

    if (DispatchLevel)
    {
        NdisDprReleaseSpinLock(&Inj->RxLock);
    }
    else
    {
        NdisReleaseSpinLock(&Inj->RxLock);
    }

    KeInsertQueueDpc(&Inj->RxDpc, NULL, NULL);
    return TRUE;
}

BOOLEAN
NblInjectReceiveAsync(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST Nbl,
    IN     BOOLEAN          DispatchLevel
    )
{
    if (Nbl == NULL)
    {
        return FALSE;
    }

    NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
    return NblInjectReceiveAsyncChain(Inj, Nbl, Nbl, 1, DispatchLevel);
}

static
VOID
NblRxInjectDpcRoutine(
    IN PKDPC    Dpc,
    IN PVOID    DeferredContext,
    IN PVOID    SystemArgument1,
    IN PVOID    SystemArgument2
    )
{
    PNBL_INJECTOR       Inj = (PNBL_INJECTOR)DeferredContext;
    PNET_BUFFER_LIST    BatchHead;
    ULONG               BatchCount;

    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    for (;;)
    {
        NdisDprAcquireSpinLock(&Inj->RxLock);
        BatchHead = Inj->RxHead;
        BatchCount = Inj->RxCount;
        Inj->RxHead = NULL;
        Inj->RxTail = NULL;
        Inj->RxCount = 0;
        NdisDprReleaseSpinLock(&Inj->RxLock);

        if (BatchHead == NULL)
        {
            break;
        }

        if (InterlockedCompareExchange(&Inj->Running, 0, 0) != 0)
        {
            NdisFIndicateReceiveNetBufferLists(
                Inj->FilterHandle,
                BatchHead,
                NDIS_DEFAULT_PORT_NUMBER,
                BatchCount,
                NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL);
        }
        else
        {
            PNET_BUFFER_LIST Curr = BatchHead;
            while (Curr != NULL)
            {
                PNET_BUFFER_LIST Next = NET_BUFFER_LIST_NEXT_NBL(Curr);
                NET_BUFFER_LIST_NEXT_NBL(Curr) = NULL;
                NblFreeDeep(Curr);
                InterlockedDecrement(&Inj->PendingReceives);
                Curr = Next;
            }
        }
    }
}

//
// SendComplete / Return splitting APIs
//
PNET_BUFFER_LIST
NblInjectorSplitSendComplete(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST NblList,
    OUT    PULONG           PassthroughCompleteCount
    )
{
    PNET_BUFFER_LIST    PassHead = NULL;
    PNET_BUFFER_LIST    PassTail = NULL;
    ULONG               PassthroughCount = 0;

    while (NblList != NULL)
    {
        PNET_BUFFER_LIST Curr = NblList;
        PNET_BUFFER_LIST ToComplete;

        NblList = NET_BUFFER_LIST_NEXT_NBL(Curr);
        NET_BUFFER_LIST_NEXT_NBL(Curr) = NULL;

        if (NblIsOwned(Inj, Curr))
        {
            PNET_BUFFER_LIST Parent = Curr->ParentNetBufferList;
            if (Parent != NULL)
            {
                NET_BUFFER_LIST_STATUS(Parent) = NET_BUFFER_LIST_STATUS(Curr);
                NET_BUFFER_LIST_NEXT_NBL(Parent) = NULL;
            }
            NblFreeDeep(Curr);
            InterlockedDecrement(&Inj->PendingSends);
            ToComplete = Parent;
        }
        else
        {
            ToComplete = Curr;
            PassthroughCount++;
        }

        if (ToComplete != NULL)
        {
            if (PassHead == NULL)
            {
                PassHead = ToComplete;
            }
            else
            {
                NET_BUFFER_LIST_NEXT_NBL(PassTail) = ToComplete;
            }
            PassTail = ToComplete;
        }
    }

    if (PassthroughCompleteCount != NULL)
    {
        *PassthroughCompleteCount = PassthroughCount;
    }

    return PassHead;
}

PNET_BUFFER_LIST
NblInjectorSplitReturn(
    IN OUT PNBL_INJECTOR    Inj,
    IN     PNET_BUFFER_LIST NblList,
    OUT    PULONG           PassDownCount
    )
{
    PNET_BUFFER_LIST    PassHead = NULL;
    PNET_BUFFER_LIST    PassTail = NULL;
    ULONG               Count = 0;

    while (NblList != NULL)
    {
        PNET_BUFFER_LIST Curr = NblList;

        NblList = NET_BUFFER_LIST_NEXT_NBL(Curr);
        NET_BUFFER_LIST_NEXT_NBL(Curr) = NULL;

        if (NblIsOwned(Inj, Curr))
        {
            NblFreeDeep(Curr);
            InterlockedDecrement(&Inj->PendingReceives);
        }
        else
        {
            if (PassHead == NULL)
            {
                PassHead = Curr;
            }
            else
            {
                NET_BUFFER_LIST_NEXT_NBL(PassTail) = Curr;
            }
            PassTail = Curr;
            Count++;
        }
    }

    if (PassDownCount != NULL)
    {
        *PassDownCount = Count;
    }

    return PassHead;
}
