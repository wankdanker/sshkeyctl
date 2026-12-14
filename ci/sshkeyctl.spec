Name: sshkeyctl
Version: %{app_version}
Release: 1
Summary: Offline SSH public key inventory and migration planning
License: LicenseRef-All-Rights-Reserved
URL: https://github.com/wankdanker/sshkeyctl
%global debug_package %{nil}
%global _binary_payload w9.gzdio
%global _build_id_links none

%description
Review local evidence of SSH key use and prepare migration checklists.

%install
install -Dm755 %{app_binary} %{buildroot}%{_bindir}/sshkeyctl

%files
%{_bindir}/sshkeyctl
