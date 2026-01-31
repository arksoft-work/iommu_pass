#pragma once

#if defined(__APPLE__) || defined(__unix__)
#define SP_IMPORT
#define SP_API
#define SP_WCHAR unsigned short
#else
#define SP_IMPORT __declspec(dllimport)
#define SP_API __stdcall
#define SP_WCHAR wchar_t
#ifdef _WIN64
#pragma comment(lib, "SProtectSDK64.lib")
#else
#pragma comment(lib, "SProtectSDK32.lib")
#endif // _WIN64
#endif // __APPLE__ || __unix__

#ifdef __cplusplus
extern "C" {
#else
#define bool int
#endif
// ��ѡ����� ��Ĭ��Ϊ Fast ���������
SP_IMPORT void SP_API SPBegin(const char* szMarkName);
// ���������
SP_IMPORT void SP_API SPBeginVirtualizeFast(const char* szMarkName);
// ����+���������
SP_IMPORT void SP_API SPBeginVirtualizeUltra(const char* szMarkName);
// �������
SP_IMPORT void SP_API SPBeginMutation(const char* szMarkName);

// * * * * * * * * * * * * ��ˮӡΪ�������ˮӡ, ���Զ����ҷ�Χ�ڴ����Ƿ���Գ�ȡ��antidumpˮӡ begin * * * * * * * * * * * *
//
// ��ѡ����� ��Ĭ��Ϊ Fast ���������
SP_IMPORT void SP_API SPBeginVMAntiDump(const char* szMarkName);
// ���������
SP_IMPORT void SP_API SPBeginVMFastAntiDump(const char* szMarkName);
// ����+���������
SP_IMPORT void SP_API SPBeginVMUltraAntiDump(const char* szMarkName);
//
// * * * * * * * * * * * * end * * * * * * * * * * * *

// ����������
SP_IMPORT void SP_API SPEnd(void);

// �����dump���
SP_IMPORT void  SP_API SPAntiDumpBegin(void);

// �����dump�������
SP_IMPORT void  SP_API SPAntiDumpEnd(void);

SP_IMPORT bool  SP_API SPIsProtected(void);

// ����Ч��ˮӡ ����ģʽ
SP_IMPORT bool SP_API SPCrc(void);

// ��������
SP_IMPORT __int64 SP_API SPCheckDebugger(void);

// ����Ƿ������������������
SP_IMPORT bool SP_API SPCheckVMacPC(void);

SP_IMPORT const char* SP_API SPDecryptStringA(const char* value);
SP_IMPORT const SP_WCHAR* SP_API SPDecryptStringW(const SP_WCHAR* value);
SP_IMPORT bool SP_API SPFreeString(const void* value);

SP_IMPORT void* SP_API SPGetCloudInfo(void* param);

#ifdef __cplusplus
}
#endif
