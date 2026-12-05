/**
* Copyright (C) 2025 Elisha Riedlinger
*
* This software is  provided 'as-is', without any express  or implied  warranty. In no event will the
* authors be held liable for any damages arising from the use of this software.
* Permission  is granted  to anyone  to use  this software  for  any  purpose,  including  commercial
* applications, and to alter it and redistribute it freely, subject to the following restrictions:
*
*   1. The origin of this software must not be misrepresented; you must not claim that you  wrote the
*      original  software. If you use this  software  in a product, an  acknowledgment in the product
*      documentation would be appreciated but is not required.
*   2. Altered source versions must  be plainly  marked as such, and  must not be  misrepresented  as
*      being the original software.
*   3. This notice may not be removed or altered from any source distribution.
*
* Created from source code found in DDrawCompat v0.5.4
* https://github.com/narzoul/DDrawCompat
*/

#include "Hook.h"
#include <sstream>
#include <stdio.h>
#include <psapi.h>

namespace
{
	constexpr DWORD MAX_EXPORT_NAME_LENGTH = 4096;

	bool IsReadableMemory(const void* address, SIZE_T size, const void* expectedAllocationBase = nullptr)
	{
		if (!address || !size)
		{
			return false;
		}

		const ULONG_PTR start = reinterpret_cast<ULONG_PTR>(address);

		if (size > (MAXULONG_PTR - start))
		{
			return false;
		}

		const ULONG_PTR end = start + size;
		ULONG_PTR current = start;

		while (current < end)
		{
			MEMORY_BASIC_INFORMATION mbi = {};

			if (!VirtualQuery(reinterpret_cast<const void*>(current), &mbi, sizeof(mbi)))
			{
				return false;
			}

			if (expectedAllocationBase &&
				mbi.AllocationBase != expectedAllocationBase)
			{
				return false;
			}

			if (mbi.State != MEM_COMMIT ||
				(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
			{
				return false;
			}

			const DWORD protection = mbi.Protect & 0xFF;

			if (protection != PAGE_READONLY &&
				protection != PAGE_READWRITE &&
				protection != PAGE_WRITECOPY &&
				protection != PAGE_EXECUTE_READ &&
				protection != PAGE_EXECUTE_READWRITE &&
				protection != PAGE_EXECUTE_WRITECOPY)
			{
				return false;
			}

			const ULONG_PTR regionStart = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);

			if (mbi.RegionSize > (MAXULONG_PTR - regionStart))
			{
				return false;
			}

			const ULONG_PTR regionEnd = regionStart + mbi.RegionSize;

			if (current < regionStart || current >= regionEnd)
			{
				return false;
			}

			current = (regionEnd < end) ? regionEnd : end;
		}

		return true;
	}

	bool IsValidImageRange(const BYTE* base, DWORD imageSize, DWORD rva, SIZE_T size)
	{
		if (!base || !size || rva >= imageSize ||
			size > static_cast<SIZE_T>(imageSize - rva))
		{
			return false;
		}

		return IsReadableMemory(base + rva, size, base);
	}

	bool ReadImageString(const BYTE* base, DWORD imageSize, DWORD rva, char* buffer, SIZE_T bufferSize)
	{
		if (!buffer || bufferSize < 2 || rva >= imageSize)
		{
			return false;
		}

		const SIZE_T maxLength = min(bufferSize - 1, static_cast<SIZE_T>(imageSize - rva));

		for (SIZE_T i = 0; i < maxLength; ++i)
		{
			if (!IsValidImageRange(base, imageSize, rva + static_cast<DWORD>(i), 1))
			{
				return false;
			}

			const char c = reinterpret_cast<const char*>(base + rva)[i];

			if (!c)
			{
				buffer[i] = '\0';
				return true;
			}

			buffer[i] = c;
		}

		buffer[0] = '\0';
		return false;
	}

	FARPROC ResolveForwardedExport(const char* forwarder)
	{
		if (!forwarder)
		{
			return nullptr;
		}

		char moduleName[MAX_EXPORT_NAME_LENGTH] = {};
		const char* functionName = nullptr;

		const char* separator = strchr(forwarder, '.');

		if (!separator || separator == forwarder || !separator[1])
		{
			return nullptr;
		}

		const SIZE_T moduleLength = static_cast<SIZE_T>(separator - forwarder);

		if (moduleLength + 5 >= sizeof(moduleName))
		{
			return nullptr;
		}

		memcpy(moduleName, forwarder, moduleLength);
		moduleName[moduleLength] = '\0';

		// Forwarder module names normally omit the DLL extension.
		if (moduleLength < 4 ||
			_stricmp(moduleName + moduleLength - 4, ".dll") != 0)
		{
			strcat_s(moduleName, sizeof(moduleName), ".dll");
		}

		functionName = separator + 1;

		HMODULE targetModule = GetModuleHandleA(moduleName);

		if (!targetModule)
		{
			targetModule = LoadLibraryA(moduleName);
		}

		if (!targetModule)
		{
			return nullptr;
		}

		if (functionName[0] == '#')
		{
			char* end = nullptr;
			const unsigned long ordinal = strtoul(functionName + 1, &end, 10);

			if (!end || *end || !ordinal || ordinal > 0xFFFF)
			{
				return nullptr;
			}

			return ::GetProcAddress(targetModule, MAKEINTRESOURCEA(static_cast<WORD>(ordinal)));
		}

		return ::GetProcAddress(targetModule, functionName);
	}
}

// Get pointer for function name from binary file in memory
FARPROC Hook::GetProcAddress(HMODULE hModule, LPCSTR functionName)
{
	if (!hModule || !functionName)
	{
		Logging::LogFormat(__FUNCTION__ " Invalid module or function name.");

		return nullptr;
	}

	auto GetFallback = [&]() -> FARPROC
	{
		return ::GetProcAddress(hModule, functionName);
	};

	const BYTE* base = reinterpret_cast<const BYTE*>(hModule);
	const bool isOrdinal = (reinterpret_cast<ULONG_PTR>(functionName) >> 16) == 0;

	const WORD requestedOrdinal = static_cast<WORD>(reinterpret_cast<ULONG_PTR>(functionName));

	__try
	{
		// Validate DOS header.
		if (!IsReadableMemory(base, sizeof(IMAGE_DOS_HEADER)))
		{
			Logging::LogFormat(__FUNCTION__ " DOS header is not readable.");

			return GetFallback();
		}

		const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);

		if (dos->e_magic != IMAGE_DOS_SIGNATURE ||
			dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)))
		{
			Logging::LogFormat(__FUNCTION__ " Invalid DOS header.");

			return GetFallback();
		}

		// Validate NT headers.
		const DWORD ntOffset = static_cast<DWORD>(dos->e_lfanew);

		if (!IsReadableMemory(base + ntOffset, sizeof(IMAGE_NT_HEADERS)))
		{
			Logging::LogFormat(__FUNCTION__ " NT headers are not readable.");

			return GetFallback();
		}

		const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + ntOffset);

		if (nt->Signature != IMAGE_NT_SIGNATURE)
		{
			Logging::LogFormat(__FUNCTION__ " Invalid NT signature.");

			return GetFallback();
		}

#ifdef _WIN64
		if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
#else
		if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
#endif
		{
			Logging::LogFormat(__FUNCTION__ " Invalid optional header magic.");

			return GetFallback();
		}

		if (nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER))
		{
			Logging::LogFormat(__FUNCTION__ " Invalid optional header size.");

			return GetFallback();
		}

		const DWORD imageSize = nt->OptionalHeader.SizeOfImage;

		if (!imageSize ||
			imageSize < sizeof(IMAGE_DOS_HEADER) ||
			ntOffset > imageSize ||
			sizeof(IMAGE_NT_HEADERS) > imageSize - ntOffset)
		{
			Logging::LogFormat(__FUNCTION__ " Invalid image size.");

			return GetFallback();
		}

		// Validate export directory availability.
		const IMAGE_DATA_DIRECTORY& exportData = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

		if (!exportData.VirtualAddress ||
			exportData.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
			!IsValidImageRange(base, imageSize, exportData.VirtualAddress, exportData.Size))
		{
			Logging::LogFormat(__FUNCTION__ " Invalid or missing export directory.");

			return GetFallback();
		}

		const DWORD exportStart = exportData.VirtualAddress;
		const DWORD exportEnd = exportStart + exportData.Size;

		const auto* exports = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + exportStart);

		const DWORD functionCount = exports->NumberOfFunctions;
		const DWORD nameCount = exports->NumberOfNames;

		if (!functionCount ||
			functionCount > imageSize / sizeof(DWORD) ||
			nameCount > functionCount ||
			nameCount > imageSize / sizeof(DWORD))
		{
			Logging::LogFormat(__FUNCTION__ " Invalid export counts.");

			return GetFallback();
		}

		// Validate export address arrays.
		if (!IsValidImageRange(base, imageSize, exports->AddressOfFunctions, static_cast<SIZE_T>(functionCount) * sizeof(DWORD)))
		{
			Logging::LogFormat(__FUNCTION__ " Invalid function address table.");

			return GetFallback();
		}

		const DWORD* funcAddrs = reinterpret_cast<const DWORD*>(base + exports->AddressOfFunctions);

		const WORD* ordinals = nullptr;
		const DWORD* nameAddrs = nullptr;

		if (nameCount)
		{
			if (!IsValidImageRange(base, imageSize, exports->AddressOfNames, static_cast<SIZE_T>(nameCount) * sizeof(DWORD)) ||
				!IsValidImageRange(base, imageSize, exports->AddressOfNameOrdinals, static_cast<SIZE_T>(nameCount) * sizeof(WORD)))
			{
				Logging::LogFormat(__FUNCTION__ " Invalid export name tables.");

				return GetFallback();
			}

			nameAddrs = reinterpret_cast<const DWORD*>(base + exports->AddressOfNames);

			ordinals = reinterpret_cast<const WORD*>(base + exports->AddressOfNameOrdinals);
		}

		DWORD functionIndex = MAXDWORD;

		// Ordinal lookup.
		if (isOrdinal)
		{
			const DWORD ordinalBase = exports->Base;

			if (requestedOrdinal < ordinalBase ||
				static_cast<DWORD>(requestedOrdinal) - ordinalBase >= functionCount)
			{
				Logging::LogFormat(__FUNCTION__ " Ordinal %u out of range (Base=%u Count=%u).", requestedOrdinal, ordinalBase, functionCount);

				return GetFallback();
			}

			functionIndex = requestedOrdinal - ordinalBase;
		}
		// Name lookup.
		else
		{
			char exportName[MAX_EXPORT_NAME_LENGTH] = {};

			for (DWORD i = 0; i < nameCount; ++i)
			{
				if (ordinals[i] >= functionCount)
				{
					continue;
				}

				char currentName[MAX_EXPORT_NAME_LENGTH] = {};

				if (!ReadImageString(base, imageSize, nameAddrs[i], currentName, sizeof(currentName)))
				{
					continue;
				}

				// Compare without allowing an unbounded string read.
				bool matches = true;

				for (SIZE_T j = 0; j < sizeof(exportName); ++j)
				{
					if (!IsReadableMemory(functionName + j, 1))
					{
						matches = false;
						break;
					}

					const char c = functionName[j];

					if (c != currentName[j])
					{
						matches = false;
						break;
					}

					if (!c)
					{
						break;
					}

					if (j == sizeof(exportName) - 1)
					{
						matches = false;
					}
				}

				if (matches)
				{
					functionIndex = ordinals[i];
					break;
				}
			}

			if (functionIndex == MAXDWORD)
			{
				Logging::LogFormat(__FUNCTION__ " Export name not found.");

				return GetFallback();
			}
		}

		const DWORD functionRva = funcAddrs[functionIndex];

		if (!functionRva)
		{
			Logging::LogFormat(__FUNCTION__ " Export has a NULL address.");

			return GetFallback();
		}

		if (functionRva >= imageSize)
		{
			Logging::LogFormat(__FUNCTION__ " Export RVA is outside the image.");

			return GetFallback();
		}

		// A function RVA inside the export directory is a forwarder.
		if (functionRva >= exportStart &&
			functionRva < exportEnd)
		{
			char forwarder[MAX_EXPORT_NAME_LENGTH] = {};

			if (!ReadImageString(base, imageSize, functionRva, forwarder, sizeof(forwarder)))
			{
				Logging::LogFormat(__FUNCTION__ " Invalid forwarded export.");

				return GetFallback();
			}

			return ResolveForwardedExport(forwarder);
		}

		return reinterpret_cast<FARPROC>(const_cast<BYTE*>(base + functionRva));
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		Logging::LogFormat(__FUNCTION__ " Exception while parsing exports. Code=0x%08X", GetExceptionCode());

		return GetFallback();
	}
}

std::string Hook::funcPtrToStr(const void* funcPtr)
{
	std::ostringstream oss;
	HMODULE module = nullptr;
	GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		static_cast<const char*>(funcPtr), &module);
	if (module)
	{
		char path[MAX_PATH] = {};
		GetModuleFileNameA(module, path, MAX_PATH);
		oss << path << "+0x" << std::hex << reinterpret_cast<DWORD>(funcPtr) - reinterpret_cast<DWORD>(module) << std::dec;
	}
	else
	{
		oss << funcPtr;
	}
	return oss.str();
}

// Get function name by ordinal from binary file
bool Hook::CheckExportAddress(HMODULE hModule, void* AddressCheck)
{
	if (!hModule)
	{
		Logging::LogFormat(__FUNCTION__ " NULL module.");
		return false;
	}

#ifdef _DEBUG
	Logging::LogFormat(__FUNCTION__ " Checking address %p.", AddressCheck);
#endif

	__try {
		PIMAGE_DOS_HEADER pIDH = (PIMAGE_DOS_HEADER)hModule;

		if (pIDH->e_magic != IMAGE_DOS_SIGNATURE)
		{
			Logging::LogFormat(__FUNCTION__ " Error: Module is not IMAGE_DOS_SIGNATURE.");
			return false;
		}

		PIMAGE_NT_HEADERS pINH = (PIMAGE_NT_HEADERS)((LPBYTE)hModule + pIDH->e_lfanew);

		if (pINH->Signature != IMAGE_NT_SIGNATURE)
		{
			Logging::LogFormat(__FUNCTION__ " Error: Module is not IMAGE_NT_SIGNATURE.");
			return false;
		}

		if (pINH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress == 0 ||
			pINH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size == 0)
		{
			Logging::LogFormat(__FUNCTION__ " Error: Could not get VirtualAddress.");
			return false;
		}

		PIMAGE_EXPORT_DIRECTORY pIED = (PIMAGE_EXPORT_DIRECTORY)((LPBYTE)hModule +
			pINH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

		if (pIED->NumberOfFunctions == 0)
		{
			Logging::LogFormat(__FUNCTION__ " Error: No export functions in the module.");
			return false;
		}

		PDWORD Address = (PDWORD)((LPBYTE)hModule + pIED->AddressOfFunctions);
		PDWORD Name = (PDWORD)((LPBYTE)hModule + pIED->AddressOfNames);
		PWORD Ordinals = (PWORD)((LPBYTE)hModule + pIED->AddressOfNameOrdinals);

		for (DWORD i = 0; i < pIED->NumberOfNames; i++)
		{
			if (::GetProcAddress(hModule, (char*)hModule + Name[i]) == AddressCheck || (void*)((DWORD)Address[Ordinals[i]] + (DWORD)hModule) == AddressCheck)
			{
				return true;
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		DWORD ErrorCode = GetExceptionCode();
		Logging::LogFormat(__FUNCTION__ " Error: Exception caught: %x", ErrorCode);
	}

	// Exit function
	return false;
}

// Get pointer for function name from binary file
HMODULE Hook::GetModuleHandle(char* ProcName)
{
	DWORD processID = GetCurrentProcessId();
	HMODULE hMods[1024];
	HANDLE hProcess;
	DWORD cbNeeded;

	if (!ProcName)
	{
		Logging::Log() << __FUNCTION__ << " Error: NULL process name.";
		return nullptr;
	}

#ifdef _DEBUG
	Logging::Log() << __FUNCTION__ << " Searching for " << ProcName << ".";
#endif

	// Get a handle to the process.
	hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processID);
	if (!hProcess)
	{
		Logging::Log() << __FUNCTION__ << " Error: Could not open process.";
		return nullptr;
	}

	// Get a list of all the modules in this process.
	if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded))
	{
		for (UINT i = 0; i < (cbNeeded / sizeof(HMODULE)); i++)
		{
			char szModName[MAX_PATH];

			// Get the full path to the module's file.
			if (GetModuleFileNameExA(hProcess, hMods[i], szModName,
				sizeof(szModName) / sizeof(char)))
			{
				// Check the module name.
				if (!_stricmp(ProcName, szModName))
				{
					// Release the handle to the process.
					CloseHandle(hProcess);

					// Return module handle
					return hMods[i];
				}
			}
		}
	}

	// Release the handle to the process.
	CloseHandle(hProcess);

	// Exit function
	Logging::Log() << __FUNCTION__ << " Error: Could not file module " << ProcName << ".";
	return nullptr;
}
