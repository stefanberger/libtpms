# --- libtpm rpm-spec ---

%define name      libtpms
%define version   0.7.13
%define release   0

# Valid crypto subsystems are 'freebl' and 'openssl'
%if "%{?crypto_subsystem}" == ""
%define crypto_subsystem openssl
%endif

# Valid build types are 'production' or 'debug'
%define build_type  production

Summary: Library providing Trusted Platform Module (TPM) functionality
Name:           %{name}
Version:        %{version}
Release:        %{release}%{?dist}
License:        BSD
Group:          Development/Libraries
Url:            http://github.com/stefanberger/libtpms
Source:         libtpms-%{version}.tar.gz
Provides:       libtpms-%{crypto_subsystem} = %{version}-%{release}

%if "%{crypto_subsystem}" == "openssl"
BuildRequires:  openssl-devel
%else
BuildRequires:  nss-devel >= 3.12.9-2
BuildRequires:  nss-softokn-freebl-devel >= 3.12.9-2
%if 0%{?rhel} > 6 || 0%{?fedora} >= 13
BuildRequires:  nss-softokn-freebl-static >= 3.12.9-2
%endif
BuildRequires:  nss-softokn-devel >= 3.12.9-2, gmp-devel
%endif
BuildRequires:  pkgconfig gawk sed
BuildRequires:  automake autoconf libtool bash coreutils gcc-c++

%if "%{crypto_subsystem}" == "openssl"
Requires:       openssl
%else
Requires:       nss-softokn-freebl >= 3.12.9-2, nss-softokn >= 3.12.9-2
%endif
Requires:       gmp

%description
A library providing TPM functionality for VMs. Targeted for integration
into Qemu.

%package        devel
Summary:        Include files for libtpms
Group:          Development/Libraries
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description   devel
Libtpms header files and documentation.

%files
%defattr(-, root, root, -)
%{_libdir}/%{name}.so.%{version}
%{_libdir}/%{name}.so.0
%doc LICENSE README CHANGES

%files devel
%defattr(-, root, root, -)

%{_libdir}/%{name}.so
%dir %{_includedir}/%{name}
%attr(644, root, root) %{_libdir}/pkgconfig/*.pc
%attr(644, root, root) %{_includedir}/%{name}/*.h
%attr(644, root, root) %{_mandir}/man3/*

%prep
%setup -q

%build

%if "%{crypto_subsystem}" == "openssl"
%define _with_openssl --with-openssl
%endif

%if "%{build_type}" == "debug"
%define _enable_debug --enable-debug
%endif

%if "%{build_type}" == "debug"
CFLAGS=-O0
%endif
./autogen.sh \
        --with-tpm2 \
        --disable-static \
        --prefix=/usr \
        --libdir=%{_libdir} \
        %{?_with_openssl} \
        %{?_enable_debug}

make %{?_smp_mflags}

%check
make check

%install
install -d -m 0755 $RPM_BUILD_ROOT%{_libdir}
install -d -m 0755 $RPM_BUILD_ROOT%{_includedir}/libtpms
install -d -m 0755 $RPM_BUILD_ROOT%{_mandir}/man3

make %{?_smp_mflags} install DESTDIR=${RPM_BUILD_ROOT}

rm -f $RPM_BUILD_ROOT%{_libdir}/libtpms.la

%post -p /sbin/ldconfig

%postun -p /sbin/ldconfig

%changelog
* Mon Nov 30 2026 Stefan Berger - 0.7.13-1
- tpm2: Validate hierarchy policy hash algorithms when loading state
- tpm2: Validate authHashAlg when unmarshalling a SESSION
- tpm2: Validate auditHashAlg when unmarshalling PERSISTENT_DATA
- tpm2: Validate s_evictNvEnd when unmarshalling the volatile state
- tpm2: Treat HASH_STATE of type HASH/HMAC with invalid hashAlg as empty
- tpm2: Normalize unsupported hashAlg in HASH_STATE_Unmarshal
- tpm2: Validate s_freeSessionSlots when unmarshalling the volatile state
- tpm2: Support marshalling and unmarshalling of SMAC state (GHSA-m5jc-r52r-v223)
- tpm2: Clear partially restored objects on unmarshalling failure
- tpm2: Reject sequence objects when referenced in certain operations
- GHSA-3j28-cv9j-8gmr:
  - tpm2: validate hash context num and md_len on unmarshal
  - tpm2: Check for *size >= 0 before casting it to UINT32
  - tpm2: Guard unmarshalling of hash state by rc == TPM_SUCCESS check
  - tpm2: Change offset from UINT16 to size_t to avoid integer overflow
  - tpm2: Set rc value in case of unexpected value of elements
  - tpm2: Add checks for *size < 0 before casting it to UINT32
- tpm2: Check size of remaining buffer to avoid out-of-bounds access (CVE-2026-85769)
- tpm12: Avoid NULL pointer dereference in TPM_DelegateUpdateVerification
- tpm12: Check key != NULL instead of handle != 0 in TPM_KeyHandleEntry_Delete
- tpm12: Clean up allocated structure on error in TPM_PCRInfo*_CreateFromBuffer
- tpm12: only roll back entries LoadContext actually added
- tpm12: reject empty decrypted data
- tpm12: Reject zero-length input in AES TPM_SymmetricKeyData_Decrypt
- tpm12: Use uint32_t for outParamStart/End in TPM_Process_PcrReset
- tpm12: Limit the lockout wait time shift in TPM_Authdata_GetState
- tpm12: Check for end of input in TPM_PKCS1_PaddingType1Check (FreeBL)
- tpm12: Reset nvIndexCount if loading of TPM_NV_INDEX_ENTRIES fails to allocate
- tpm12: mask ADIP scheme byte of entityType in TPM_Process_DSAP
- tpm12: check buffer size before tag read in Seal and ActivateIdentity
- tpm12: Cast uint32_t to uint64_t to avoid integer overflow through addition (GHSA-mj5h-vxqm-vjf9)
- tpm12: Check stream_size first before accessing element of stream
- tpm12: Mark '1' as unsigned to allow for 31 bit shift
- tpm12: Address a FIXME to limit MSAlist number and wrong memory allocation (GHSA-q844-94j6-gj2p)
- tpm12: reject non-block-aligned CBC input in TPM_SymmetricKeyData_Decrypt (GHSA-627q-vjcr-3fjj)
- tpm2: Improve OaepDecode constant-timeness (CVE-2026-6727)
- Sync: Clear OBJECT on ObjectFlush (CVE-2026-6726)
- Fix a compilation error in TPMLIB_GetPlaintext

* Tue Jun 10 2025 Stefan Berger - 0.7.12-1
- tpm2: Fix potential out-of-bound access & abort due to HMAC signing issue (CVE-2025-49133)
- tpm2: Check size of buffer before accessing it (CVE-2023-1017 & -1018)
- tpm2: Do not call EVP_PKEY_CTX_set0_rsa_oaep_label() for label of size 0 (OSSL 3)
- tpm2: Return TPM_RC_VALUE upon decryption failure
- tpm2: Fix the returned number in the JSON
- tpm12: Replace include of engine.h with err.h

* Fri Nov 11 2022 Stefan Berger - 0.7.11-1
- tpm2: Do not set RSA_FLAG_NO_BLINDING on RSA keys anymore
- tpm2: Fix a potential overflow expression (coverity)
- tpm2: Fix size check in CryptSecretDecrypt
- tpm2: Check return code of BN_div()
- tpm2: Do not write permanent state if only clock changed

* Mon Sep 20 2021 Stefan Berger - 0.7.10-1
- tpm2: Marshal event sequence objects' hash state
- tpm2: Fixes for building and running with OpenSSL 3.0

* Wed Sep 01 2021 Stefan Berger - 0.7.9-1
- tpm2: NVMarshal: Handle index orderly RAM without 0-sized terminating node
- tpm2: Initialize a whole OBJECT before using it

* Wed Jun 23 2021 Stefan Berger - 0.7.8-1
- tpm2: Reset too large size indicators in TPM2B to avoid access beyond buffer

* Mon Mar 01 2021 Stefan Berger - 0.7.7-1
- tpm2: CryptSym: fix AES output IV; a CVE has been filed for this issue

* Fri Feb 26 2021 Stefan Berger - 0.7.6-1
- Fixed a suspend/resume problem when public keys are loaded
- Addressed Coverity issues

* Thu Feb 18 2021 Stefan Berger - 0.7.5-1
- Addressed UBSAN and cppcheck detected issues
- Return proper size of ECC Parameters to pass HLK tests

* Mon Oct 26 2020 Stefan Berger - 0.7.4-1
- Addressed potential constant-time issues in TPM 1.2 and TPM 2 code

* Fri Jul 10 2020 Stefan Berger - 0.7.3-1
- Fixed set of PCRs belonging to TCB group

* Wed May 27 2020 Stefan Berger - 0.7.2-1
- Bugfixes related to RSA signing, decryption, and symmetric decryption.

* Mon May 18 2020 Stefan Berger - 0.7.1-1
- Backports and other bugfixes.

* Mon Jan 15 2018 Stefan Berger - 0.6.0-1
- Release of version 0.6.0 with TPM 2.0 support

* Mon Jun 30 2014 Stefan Berger - 0.5.2-1
- Updated to version 0.5.2
- coverity fixes
- fixes for ARM64 using __aarch64__

* Sat Jun 07 2014 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 0.5.1-20.1
- Rebuilt for https://fedoraproject.org/wiki/Fedora_21_Mass_Rebuild

* Sat Aug 03 2013 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 0.5.1-19
- Rebuilt for https://fedoraproject.org/wiki/Fedora_20_Mass_Rebuild

* Mon Mar 25 2013 Stefan Berger - 0.5.1-18
- Ran autoreconf for support of aarch64
- Checking for __arm64__ in code

* Thu Feb 14 2013 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 0.5.1-17
- Rebuilt for https://fedoraproject.org/wiki/Fedora_19_Mass_Rebuild

* Thu Jul 19 2012 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 0.5.1-16
- Rebuilt for https://fedoraproject.org/wiki/Fedora_18_Mass_Rebuild

* Fri Feb 17 2012 Peter Robinson <pbrobinson@fedoraproject.org> - 0.5.1-15
- Add dist tag as required by package guidelines

* Fri Jan 27 2012 Stefan Berger - 0.5.1-14
- fix gcc-4.7 compilation problem

* Fri Jan 13 2012 Fedora Release Engineering <rel-eng@lists.fedoraproject.org> - 0.5.1-13
- Rebuilt for https://fedoraproject.org/wiki/Fedora_17_Mass_Rebuild

* Tue Dec 20 2011 Dan Horák <dan[at]danny.cz> - 0.5.1-12
- fix build on secondary arches

* Wed Nov 2 2011 Stefan Berger - 0.5.1-11
- added (lib)gmp as runtime dependency

* Sat Oct 8 2011 Stefan Berger - 0.5.1-10
- internal fixes; callback fixes

* Tue Aug 30 2011 Stefan Berger - 0.5.1-9
- new directory structure and build process

* Tue Jul 12 2011 Stefan Berger - 0.5.1-8
- added pkgconfig as build dependency
- enabling __powerpc__ build following Bz 728220

* Wed May 25 2011 Stefan Berger - 0.5.1-7
- increasing NVRAM area space to have enough room for certificates

* Wed May 25 2011 Stefan Berger - 0.5.1-6
- adding libtpms.pc pkg-config file

* Wed Apr 13 2011 Stefan Berger - 0.5.1-5
- adding BuildRequires for nss-softokn-freebl-static
- several libtpms-internal changes around state serialization and 
  deserialization
- fixes to libtpms makefile (makefile-libtpms)
- adding build_type to generate a debug or production build
- need nss-devel to have nss-config

* Tue Mar 08 2011 Stefan Berger - 0.5.1-4
- small fixes to libtpms makefile

* Fri Feb 25 2011 Stefan Berger - 0.5.1-3
- removing release from tar ball name
- Use {?_smp_mflags} for make rather than hardcoding it
- Fixing post and postun scripts; removing the scripts for devel package
- Fixing usage of defattr
- Adding version information into the changelog headers and spaces between the changelog entries
- Adding LICENSE, README and CHANGELOG file into tar ball and main rpm
- Removing clean section
- removed command to clean the build root
- adding library version to the libries required for building and during
  runtime
- Extended Requires in devel package with {?_isa}

* Fri Feb 18 2011 Stefan Berger - 0.5.1-2
- make rpmlint happy by replacing tabs with spaces
- providing a valid URL for the tgz file
- release is now 2 -> 0.5.1-2

* Mon Jan 17 2011 Stefan Berger - 0.5.1-1
- Update version to 0.5.1

* Fri Jan 14 2011 Stefan Berger - 0.5.0-1
- Changes following Fedora review comments

* Thu Dec 2 2010 Stefan Berger
- Small tweaks after reading the FedoreCore packaging requirements

* Tue Nov 16 2010 Stefan Berger
- Created initial version of rpm spec files
- Version of library is now 0.5.0
- Debuginfo rpm is built but empty -- seems to be a known problem
  Check https://bugzilla.redhat.com/show_bug.cgi?id=209316
