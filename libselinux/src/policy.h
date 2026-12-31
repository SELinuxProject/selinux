#ifndef _POLICY_H_
#define _POLICY_H_

/* Private definitions used internally by libselinux. */

/*
 * xattr name for SELinux attributes.
 * This may have been exported via Kernel uapi header.
 */
#ifndef XATTR_NAME_SELINUX
#define XATTR_NAME_SELINUX "security.selinux"
#endif

/* Initial length guess for getting contexts. */
#define INITCONTEXTLEN 255

/* selinux file system type */
#define SELINUXFS "selinuxfs"

/* selinuxfs magic number */
#define SELINUX_MAGIC 0xf97cff8c

/* selinux mount location */
#define SELINUXMNT "/sys/fs/selinux"

/* selinuxfs mount point */
extern char *selinux_mnt;

/*
 * SELINUXMNT while selinuxfs is mounted there and no copy of that path could
 * be allocated for selinux_mnt, NULL otherwise. selinux_mnt itself only ever
 * holds memory from malloc(), see set_selinuxmnt().
 */
extern const char *selinux_mnt_default;

/* Where selinuxfs is mounted, NULL if SELinux is disabled. */
static inline const char *selinuxfs_path(void)
{
	return selinux_mnt ? selinux_mnt : selinux_mnt_default;
}

#define FILECONTEXTS "/etc/security/selinux/file_contexts"

#define DEFAULT_POLICY_VERSION 15

#endif
