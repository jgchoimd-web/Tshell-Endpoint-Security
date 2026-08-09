# RPM spec for Tshell Endpoint Security.
#
# This packages an already-built binary rather than compiling during rpmbuild,
# so the artifact matches exactly what was tested. Pass the staging tree in with
#   rpmbuild -bb --define "_stage /path/to/stage" packaging/linux/tshell.spec

%global debug_package %{nil}
%global __strip /bin/true

Name:           tshell-endpoint-security
Version:        %{?_version}%{!?_version:0.1.0}
Release:        1%{?dist}
Summary:        Portable endpoint security agent with a local dashboard
Summary(ko):    로컬 대시보드를 갖춘 포터블 엔드포인트 보안 에이전트

License:        Apache-2.0
URL:            https://github.com/jgchoimd-web/Tshell-Endpoint-Security
BuildArch:      x86_64

Requires:       webkit2gtk4.1
Requires:       gtk3
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
Tshell is a portable, user-space endpoint security agent. It provides bounded
static malware scanning, periodic filesystem observation with reconciliation,
reversible content-addressed quarantine, and a loopback dashboard that can run
in a native window.

It is not a kernel pre-execution blocker. Detection happens after a file is
observed, so the agent reports `audit_only` or `degraded` rather than claiming
complete protection, and it does not replace a full anti-malware product.

%description -l ko
Tshell은 사용자 공간에서 동작하는 포터블 엔드포인트 보안 에이전트입니다.
한도가 적용된 정적 악성코드 검사, 재조정을 포함한 주기적 파일 관찰, 가역적
콘텐츠 주소 격리, 네이티브 창으로 열 수 있는 루프백 대시보드를 제공합니다.

커널 실행 전 차단기가 아닙니다. 파일이 관찰된 뒤에 탐지가 이루어지므로 완전한
보호를 주장하지 않고 `audit_only` 또는 `degraded` 상태를 정직하게 보고합니다.

%prep
# Nothing to unpack: the staging tree is supplied by the caller.

%build
# Nothing to build: the binary is prebuilt and tested before packaging.

%install
rm -rf %{buildroot}
install -D -m 0755 %{_stage}/tshell-agent          %{buildroot}%{_libexecdir}/tshell/tshell-agent
install -D -m 0755 %{_stage}/tshell-desktop-launcher.sh %{buildroot}%{_libexecdir}/tshell/tshell-desktop-launcher.sh
install -d -m 0755 %{buildroot}%{_bindir}
ln -sf %{_libexecdir}/tshell/tshell-desktop-launcher.sh %{buildroot}%{_bindir}/tshell-desktop

install -D -m 0640 %{_stage}/tshell.toml           %{buildroot}%{_sysconfdir}/tshell/tshell.toml
install -D -m 0640 %{_stage}/rules.json            %{buildroot}%{_sysconfdir}/tshell/rules.json

install -D -m 0644 %{_stage}/tshell-agent.service  %{buildroot}%{_prefix}/lib/systemd/system/tshell-agent.service
install -D -m 0644 %{_stage}/tshell-agent.sysusers %{buildroot}%{_prefix}/lib/sysusers.d/tshell-agent.conf
install -D -m 0644 %{_stage}/tshell-agent.tmpfiles %{buildroot}%{_prefix}/lib/tmpfiles.d/tshell-agent.conf

install -D -m 0644 %{_stage}/com.tshell.EndpointSecurity.desktop \
  %{buildroot}%{_datadir}/applications/com.tshell.EndpointSecurity.desktop
install -D -m 0644 %{_stage}/tshell-mark.png \
  %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/com.tshell.EndpointSecurity.png

# Dashboard assets: directories 0755, regular files 0644, no symlinks.
install -d -m 0755 %{buildroot}%{_datadir}/tshell/ui
cp -r --no-preserve=mode,ownership %{_stage}/ui/. %{buildroot}%{_datadir}/tshell/ui/
find %{buildroot}%{_datadir}/tshell/ui -type d -exec chmod 0755 {} +
find %{buildroot}%{_datadir}/tshell/ui -type f -exec chmod 0644 {} +

install -D -m 0644 %{_stage}/LICENSE   %{buildroot}%{_datadir}/licenses/%{name}/LICENSE
install -D -m 0644 %{_stage}/README.md %{buildroot}%{_datadir}/doc/%{name}/README.md
install -D -m 0644 %{_stage}/SECURITY.md %{buildroot}%{_datadir}/doc/%{name}/SECURITY.md

%post
%systemd_post tshell-agent.service
systemd-sysusers tshell-agent.conf >/dev/null 2>&1 || :
systemd-tmpfiles --create tshell-agent.conf >/dev/null 2>&1 || :
chown root:tshell %{_sysconfdir}/tshell/tshell.toml %{_sysconfdir}/tshell/rules.json 2>/dev/null || :

%preun
%systemd_preun tshell-agent.service

%postun
%systemd_postun_with_restart tshell-agent.service

%files
%license %{_datadir}/licenses/%{name}/LICENSE
%doc %{_datadir}/doc/%{name}/README.md
%doc %{_datadir}/doc/%{name}/SECURITY.md
%{_libexecdir}/tshell/tshell-agent
%{_libexecdir}/tshell/tshell-desktop-launcher.sh
%{_bindir}/tshell-desktop
%dir %attr(0750,root,tshell) %{_sysconfdir}/tshell
%config(noreplace) %attr(0640,root,tshell) %{_sysconfdir}/tshell/tshell.toml
%config(noreplace) %attr(0640,root,tshell) %{_sysconfdir}/tshell/rules.json
%{_prefix}/lib/systemd/system/tshell-agent.service
%{_prefix}/lib/sysusers.d/tshell-agent.conf
%{_prefix}/lib/tmpfiles.d/tshell-agent.conf
%{_datadir}/applications/com.tshell.EndpointSecurity.desktop
%{_datadir}/icons/hicolor/256x256/apps/com.tshell.EndpointSecurity.png
%{_datadir}/tshell/ui

%changelog
* Sun Aug 09 2026 Tshell Endpoint Security contributors - 0.1.0-1
- Initial package: bounded static scanning, periodic observation with
  reconciliation, reversible quarantine, and a native-window dashboard.
