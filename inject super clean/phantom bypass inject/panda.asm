EXTERN SSNtOpenProcess:DWORD               
EXTERN AddrNtOpenProcess:QWORD  

EXTERN SSNtAllocateVirtualMemory:DWORD               
EXTERN AddrNtAllocateVirtualMemory:QWORD       

EXTERN SSNtWriteVirtualMemory:DWORD                  
EXTERN AddrNtWriteVirtualMemory:QWORD            

EXTERN SSNtQueueApcThread:DWORD                      
EXTERN AddrNtQueueApcThread:QWORD                

EXTERN SSNtWaitForSingleObject:DWORD                
EXTERN AddrNtWaitForSingleObject:QWORD          

EXTERN SSNtProtectVirtualMemory:DWORD                
EXTERN AddrNtProtectVirtualMemory:QWORD

.CODE  


NtOpen PROC
    mov r10, rcx                                    
    mov eax, SSNtOpenProcess               
    jmp QWORD PTR [AddrNtOpenProcess]  
NtOpen ENDP                        



NtAllocateVM PROC
    mov r10, rcx                                    
    mov eax, SSNtAllocateVirtualMemory               
    jmp QWORD PTR [AddrNtAllocateVirtualMemory]  
NtAllocateVM ENDP                        



NtWriteVM PROC
    mov r10, rcx
    mov eax, SSNtWriteVirtualMemory
    jmp QWORD PTR [AddrNtWriteVirtualMemory]
NtWriteVM ENDP



NtQueueApcThreadStub PROC
    mov r10, rcx
    mov eax, SSNtQueueApcThread
    jmp QWORD PTR [AddrNtQueueApcThread]
NtQueueApcThreadStub ENDP



NtWFSObject PROC
    mov r10, rcx
    mov eax, SSNtWaitForSingleObject
    jmp QWORD PTR [AddrNtWaitForSingleObject]
NtWFSObject ENDP



NtProtectVM PROC
    mov r10, rcx
    mov eax, SSNtProtectVirtualMemory
    jmp QWORD PTR [AddrNtProtectVirtualMemory]
NtProtectVM ENDP

END  
