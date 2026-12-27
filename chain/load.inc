/* ArmVirtQemu only. One read-only ESP file, restricted to allocated guest RAM. */
#if B22_BOARD || PROBE_NEGATIVE
#error "invalid payload build"
#endif
#include <Protocol/SimpleFileSystem.h>
#include "Payload.h"
_Static_assert(K_PA >= 0x48000000 && K_PA < 0x48200000 && K_WINDOW == 0x10000000, "guest aperture");
_Static_assert(K_BYTES <= K_WINDOW - 0x200000 && K_ARGS + 0x480 <= K_PA + K_BYTES &&
               K_ARGS >= K_PA && K_ENTRY >= K_PA && K_ENTRY < K_ARGS, "guest layout");
STATIC BOOLEAN LoadGuest(B22_CONTEXT *C) {
 EFI_LOADED_IMAGE_PROTOCOL *Image;
 EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
 EFI_FILE_PROTOCOL *Root=NULL,*F=NULL;
 EFI_PHYSICAL_ADDRESS Pa=K_PA;
 EFI_BOOT_SERVICES *Bs=C->Bs;
 DARWIN_BOOT_ARGS *A=(DARWIN_BOOT_ARGS *)(UINTN)K_ARGS;
 BOOLEAN Ok=FALSE;
 UINT8 Extra;
 UINTN Size=K_BYTES;
 if(Bs->HandleProtocol(C->Image,&gEfiLoadedImageProtocolGuid,(VOID **)&Image)!=EFI_SUCCESS ||
    Bs->HandleProtocol(Image->DeviceHandle,&gEfiSimpleFileSystemProtocolGuid,(VOID **)&Fs)!=EFI_SUCCESS ||
    !Capture(Bs,&C->Map) || !B22Cover(&C->Map,K_PA,K_WINDOW,7,FALSE) ||
    Bs->AllocatePages(AllocateAddress,EfiLoaderData,K_WINDOW/4096,&Pa)!=EFI_SUCCESS || Pa!=K_PA)return FALSE;
 if(!Capture(Bs,&C->Map)||!B22Cover(&C->Map,K_PA,K_WINDOW,2,FALSE))return FALSE;
 if(Fs->OpenVolume(Fs,&Root)!=EFI_SUCCESS)return FALSE;
 if(Root->Open(Root,&F,L"\\IMAGE.BIN",EFI_FILE_MODE_READ,0)==EFI_SUCCESS){
  if(F->Read(F,&Size,(VOID *)(UINTN)Pa)==EFI_SUCCESS && Size==K_BYTES){
   Size=1;
   Ok=F->Read(F,&Size,&Extra)==EFI_SUCCESS && !Size;
  }
  if(F->Close(F)!=EFI_SUCCESS)Ok=FALSE;
 }
 if(Root->Close(Root)!=EFI_SUCCESS)Ok=FALSE;
 return Ok && A->Revision==2 && A->Version==2 && A->VirtualBase==K_VA &&
        A->PhysicalBase==K_PA && A->MemorySize==K_WINDOW && A->MemorySizeActual==K_WINDOW &&
        A->TopOfKernelData==K_PA+K_BYTES && !A->Video[0] && !A->BootFlags &&
        (K_ENTRY&3)==0 && (K_ARGS&16383)==0 && ((K_VA^K_PA)&0x1fffff)==0;
}
