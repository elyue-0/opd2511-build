/* ArmVirtQemu only. One read-only ESP file, restricted to allocated guest RAM. */
#if B22_BOARD || PROBE_NEGATIVE
#error "invalid payload build"
#endif
#include <Protocol/SimpleFileSystem.h>
#include "Payload.h"
/* XNU maps the enclosing 2 MiB blocks first. Own the prefix as well
   as the complete advertised window. The entry stays at the Mach-O offset. */
#define RESERVE_BASE (K_PA & ~0x1fffffULL)
#define RESERVE_BYTES (K_WINDOW + (K_PA - RESERVE_BASE))
_Static_assert((RESERVE_BASE == 0x48000000 || RESERVE_BASE == 0x108000000ULL ||
                RESERVE_BASE == 0x886000000ULL) &&
               (K_WINDOW == 0x10000000 ||
                (K_PA == 0x108004000ULL && K_ARGS == 0x1107fc000ULL && K_POC && K_TIMING && K_SCANOUT &&
                 ((K_WINDOW == 0x20000000 && K_BYTES == 0x107fc000ULL) ||
                  (K_WINDOW == 0x30000000 && K_BYTES == 0x1f7fc000ULL &&
                   K_VA == 0xfffffff007004000ULL)))) && !(K_PA&4095) &&
               K_PA+K_BYTES <= RESERVE_BASE+K_WINDOW, "guest aperture");
_Static_assert(K_BYTES <= K_WINDOW - 0x200000 && K_ARGS + 0x480 <= K_PA + K_BYTES &&
               K_ARGS >= K_PA && K_ENTRY >= K_PA && K_ENTRY < K_ARGS, "guest layout");
STATIC BOOLEAN LoadGuest(B22_CONTEXT *C) {
 EFI_LOADED_IMAGE_PROTOCOL *Image;
 EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
 EFI_FILE_PROTOCOL *Root=NULL,*F=NULL;
 EFI_PHYSICAL_ADDRESS Pa=RESERVE_BASE;
 EFI_BOOT_SERVICES *Bs=C->Bs;
 DARWIN_BOOT_ARGS *A=(DARWIN_BOOT_ARGS *)(UINTN)K_ARGS;
 BOOLEAN Ok=FALSE;
 UINT8 Extra;
 UINTN Size=K_BYTES;
 if(Bs->HandleProtocol(C->Image,&gEfiLoadedImageProtocolGuid,(VOID **)&Image)!=EFI_SUCCESS ||
    Bs->HandleProtocol(Image->DeviceHandle,&gEfiSimpleFileSystemProtocolGuid,(VOID **)&Fs)!=EFI_SUCCESS ||
    !Capture(Bs,&C->Map) || !B22Cover(&C->Map,RESERVE_BASE,RESERVE_BYTES,7,FALSE) ||
    Bs->AllocatePages(AllocateAddress,EfiLoaderData,RESERVE_BYTES/4096,&Pa)!=EFI_SUCCESS || Pa!=RESERVE_BASE)return FALSE;
 if(!Capture(Bs,&C->Map)||!B22Cover(&C->Map,RESERVE_BASE,RESERVE_BYTES,2,FALSE))return FALSE;
 Pa=K_PA;
 if(Fs->OpenVolume(Fs,&Root)!=EFI_SUCCESS)return FALSE;
 if(Root->Open(Root,&F,L"\\IMAGE.BIN",EFI_FILE_MODE_READ,0)==EFI_SUCCESS){
  if(F->Read(F,&Size,(VOID *)(UINTN)Pa)==EFI_SUCCESS && Size==K_BYTES){
   Size=1;
   Ok=F->Read(F,&Size,&Extra)==EFI_SUCCESS && !Size;
  }
  if(F->Close(F)!=EFI_SUCCESS)Ok=FALSE;
 }
 if(Root->Close(Root)!=EFI_SUCCESS)Ok=FALSE;
#if K_SCANOUT
 /* Only the reserved BGRX ramfb validated by B28 in this ArmVirt guest.
    Require the entire GOP aperture below the kernel's private RAM window. */
 {
  CONST B22_FRAME *G=&C->Frame;
  if(!Ok || !SameGop(C) || G->Format!=1 || G->Width!=800 || G->Stride!=800 ||
     G->Height!=600 || G->Base<0x40000000ULL || (G->Base&4095) ||
     G->Base>=0x48000000ULL || G->Bytes>0x48000000ULL-G->Base ||
     G->Bytes<3200*600)return FALSE;
  for(UINTN I=0;I<6;I++)if(A->Video[I])return FALSE;
  A->Video[0]=G->Base;A->Video[1]=1;A->Video[2]=G->Stride*4;
  A->Video[3]=G->Width;A->Video[4]=G->Height;A->Video[5]=32;
 }
#else
 if(!Ok || A->Video[0])return FALSE;
#endif
#if K_WINDOW == 0x30000000
 if(A->DeviceTree!=K_VA+(K_ARGS+4096-K_PA) || A->DeviceTreeLength!=10404)return FALSE;
#endif
 return A->Revision==2 && A->Version==2 && A->VirtualBase==K_VA &&
        A->PhysicalBase==K_PA && A->MemorySize==K_WINDOW && A->MemorySizeActual==K_WINDOW &&
        A->TopOfKernelData==K_PA+K_BYTES && !A->BootFlags &&
        (K_ENTRY&3)==0 && (K_ARGS&16383)==0 && ((K_VA^K_PA)&0x1fffff)==0;
}
