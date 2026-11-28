<bool only_manager(void)
{
	return is_manager();
}

bool only_root(void)
{
	return current_uid().val == 0;
}

bool require_load_policy_perm(void)
{
#if defined(KSU_COMPAT_HAS_CURRENT_SID) && \
	(LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0) || defined(KSU_COMPAT_HAS_SELINUX_STATE))
	return ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY,
				       SECURITY__LOAD_POLICY, NULL) == 0;
#else
	// no current_sid()/selinux_state on this kernel; keep the old root-only gate
	return only_root();
#endif
}

bool manager_or_root(void)
{
	return current_uid().val == 0 || is_manager();
}

bool always_allow(void)
{
	return true;
}

bool allowed_for_su(void)
{
	return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);

}
