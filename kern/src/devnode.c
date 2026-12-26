// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 bszapp
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "control.h"
#include "devnode.h"
#include "wire.h"

static ssize_t mih_dev_read(struct file *file, char __user *buffer,
			    size_t length, loff_t *position)
{
	char *status;
	int size;
	ssize_t ret;

	(void)file;
	status = kmalloc(4096, GFP_KERNEL);
	if (!status) {
		return -ENOMEM;
	}
	size = mih_control_status(status, 4096);
	ret = simple_read_from_buffer(buffer, length, position, status, size);
	kfree(status);
	return ret;
}

static ssize_t mih_dev_write(struct file *file, const char __user *buffer,
			     size_t length, loff_t *position)
{
	char command[96];

	(void)file;
	(void)position;
	if (!length || length >= sizeof(command)) {
		return -EINVAL;
	}
	if (copy_from_user(command, buffer, length)) {
		return -EFAULT;
	}
	command[length] = 0;
	return mih_control_exec(command, length);
}

static long mih_dev_ioctl(struct file *file, unsigned int command,
			  unsigned long argument)
{
	struct cm_audio_wire wire;
	int err;

	(void)file;
	if (command == CM_UI_THREAD || command == CM_UI_COMMAND ||
	    command == CM_UI_REPORT) {
		return mih_control_ui_ioctl(command, argument);
	}
	if (command == CM_AUDIO_GET) {
		err = mih_control_audio_get(&wire);
		if (err) {
			return err;
		}
		return copy_to_user((void __user *)argument, &wire,
				    sizeof(wire)) ? -EFAULT : 0;
	}
	if (command == CM_AUDIO_REPORT) {
		if (copy_from_user(&wire, (void __user *)argument, sizeof(wire))) {
			return -EFAULT;
		}
		return mih_control_audio_report(&wire);
	}
	return -ENOTTY;
}

static const struct file_operations mih_dev_ops = {
	.owner = THIS_MODULE,
	.read = mih_dev_read,
	.write = mih_dev_write,
	.unlocked_ioctl = mih_dev_ioctl,
	.compat_ioctl = mih_dev_ioctl,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	.llseek = noop_llseek,
#else
	.llseek = no_llseek,
#endif
};

static struct miscdevice mih_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "madeinheaven",
	.fops = &mih_dev_ops,
	.mode = 0600,
};

static bool mih_dev_registered;

int mih_devnode_init(void)
{
	int err;

	if (mih_dev_registered) {
		return 0;
	}
	err = misc_register(&mih_dev);
	if (!err) {
		mih_dev_registered = true;
	}
	return err;
}

void mih_devnode_exit(void)
{
	if (!mih_dev_registered) {
		return;
	}
	misc_deregister(&mih_dev);
	mih_dev_registered = false;
}
