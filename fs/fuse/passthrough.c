/*
 * FUSE passthrough, Android ABI (android12-5.10 "ANDROID: fuse: Add support for passthrough
 * read/write" and follow-ups, ioctl API V2), ported to the 3.10 aio_read/aio_write interface.
 *
 * The daemon registers a lower file with FUSE_DEV_IOC_PASSTHROUGH_OPEN and returns the id in
 * fuse_open_out.passthrough_fh. Reads, writes, splice reads and mmap of that FUSE file then go
 * to the lower file with the daemon's credentials instead of round-tripping through the daemon,
 * and the data is cached once (in the lower inode) instead of twice.
 *
 * Differences from 5.10: the lower file may provide only ->read/->write (sdcardfs), splice_read
 * is passed through as well (3.10's generic_file_splice_read would read the FUSE page cache),
 * O_APPEND/O_SYNC of the FUSE file are applied to the lower write, clean FUSE page cache over a
 * written range is dropped, a shared writable mmap needs a writable lower file, only regular
 * lower files are accepted, and a failed idr_alloc no longer drops the lower file twice.
 */

#include "fuse_i.h"

#include <linux/aio.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/idr.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/splice.h>
#include <linux/uio.h>

static void fuse_copyattr(struct file *dst_file, struct file *src_file)
{
	struct inode *dst = file_inode(dst_file);
	struct inode *src = file_inode(src_file);
	struct fuse_conn *fc = get_fuse_conn(dst);
	loff_t size = i_size_read(src);

	/* fuse_change_attributes() writes i_size under fc->lock, without i_mutex */
	spin_lock(&fc->lock);
	get_fuse_inode(dst)->attr_version = ++fc->attr_version;
	dst->i_atime = src->i_atime;
	dst->i_mtime = src->i_mtime;
	dst->i_ctime = src->i_ctime;
	/*
	 * With the writeback cache another open may hold dirty pages past the
	 * lower file's end. Shrinking i_size would drop them.
	 */
	if (!fc->writeback_cache || size > i_size_read(dst))
		i_size_write(dst, size);
	spin_unlock(&fc->lock);
}

static void fuse_file_accessed(struct file *dst_file, struct file *src_file)
{
	struct inode *dst = file_inode(dst_file);
	struct inode *src = file_inode(src_file);

	if (dst_file->f_flags & O_NOATIME)
		return;

	if (!timespec_equal(&dst->i_mtime, &src->i_mtime) ||
	    !timespec_equal(&dst->i_ctime, &src->i_ctime)) {
		dst->i_mtime = src->i_mtime;
		dst->i_ctime = src->i_ctime;
	}

	touch_atime(&dst_file->f_path);
}

/* do_sync_readv_writev() / do_loop_readv_writev() of fs/read_write.c (static there) */
static ssize_t passthrough_rw(struct file *lower, int type, const struct iovec *iov,
			      unsigned long nr_segs, size_t len, loff_t *ppos)
{
	ssize_t (*afn)(struct kiocb *, const struct iovec *, unsigned long, loff_t);
	ssize_t ret = 0;

	afn = type == READ ? lower->f_op->aio_read : lower->f_op->aio_write;
	if (afn) {
		struct kiocb kiocb;

		init_sync_kiocb(&kiocb, lower);
		kiocb.ki_pos = *ppos;
		kiocb.ki_left = len;
		kiocb.ki_nbytes = len;
		ret = afn(&kiocb, iov, nr_segs, kiocb.ki_pos);
		if (ret == -EIOCBQUEUED)
			ret = wait_on_sync_kiocb(&kiocb);
		*ppos = kiocb.ki_pos;
		return ret;
	}

	for (; nr_segs; nr_segs--, iov++) {
		ssize_t nr;

		if (type == READ)
			nr = lower->f_op->read(lower, iov->iov_base, iov->iov_len, ppos);
		else
			nr = lower->f_op->write(lower, iov->iov_base, iov->iov_len, ppos);
		if (nr < 0) {
			if (!ret)
				ret = nr;
			break;
		}
		ret += nr;
		if (nr != iov->iov_len)
			break;
	}
	return ret;
}

ssize_t fuse_passthrough_aio_read(struct kiocb *iocb, const struct iovec *iov,
				  unsigned long nr_segs, loff_t pos)
{
	struct file *fuse_filp = iocb->ki_filp;
	struct fuse_file *ff = fuse_filp->private_data;
	struct file *lower = ff->passthrough.filp;
	size_t len = iov_length(iov, nr_segs);
	const struct cred *old_cred;
	ssize_t ret;

	if (!len)
		return 0;
	if (!(lower->f_mode & FMODE_READ))
		return -EBADF;

	old_cred = override_creds(ff->passthrough.cred);
	ret = rw_verify_area(READ, lower, &pos, len);
	if (ret >= 0) {
		ret = passthrough_rw(lower, READ, iov, nr_segs, len, &pos);
		if (ret > 0) {
			fsnotify_access(lower);
			iocb->ki_pos = pos;
		}
	}
	revert_creds(old_cred);

	fuse_file_accessed(fuse_filp, lower);

	return ret;
}

ssize_t fuse_passthrough_aio_write(struct kiocb *iocb, const struct iovec *iov,
				   unsigned long nr_segs, loff_t pos)
{
	struct file *fuse_filp = iocb->ki_filp;
	struct fuse_file *ff = fuse_filp->private_data;
	struct inode *fuse_inode = file_inode(fuse_filp);
	struct file *lower = ff->passthrough.filp;
	size_t len = iov_length(iov, nr_segs);
	const struct cred *old_cred;
	loff_t start;
	ssize_t ret;

	if (!len)
		return 0;
	if (!(lower->f_mode & FMODE_WRITE))
		return -EBADF;

	mutex_lock(&fuse_inode->i_mutex);

	fuse_copyattr(fuse_filp, lower);

	old_cred = override_creds(ff->passthrough.cred);
	if ((fuse_filp->f_flags & O_APPEND) && !(lower->f_flags & O_APPEND))
		pos = i_size_read(file_inode(lower));
	start = pos;
	ret = rw_verify_area(WRITE, lower, &pos, len);
	if (ret >= 0) {
		file_start_write(lower);
		ret = passthrough_rw(lower, WRITE, iov, nr_segs, len, &pos);
		file_end_write(lower);
	}
	if (ret > 0) {
		fsnotify_modify(lower);
		iocb->ki_pos = pos;
		if (((fuse_filp->f_flags & O_DSYNC) || IS_SYNC(fuse_inode)) &&
		    !(lower->f_flags & O_DSYNC)) {
			int err = vfs_fsync_range(lower, start, start + ret - 1,
						  !(fuse_filp->f_flags & __O_SYNC));

			if (err)
				ret = err;
		}
	}
	revert_creds(old_cred);

	if (pos > start) {
		struct address_space *mapping = fuse_inode->i_mapping;

		fuse_copyattr(fuse_filp, lower);
		/*
		 * Drop clean FUSE page cache a non-passthrough open may hold over the written
		 * range (no I/O: dirty, locked or mapped pages are left alone).
		 */
		if (mapping->nrpages)
			invalidate_mapping_pages(mapping, start >> PAGE_CACHE_SHIFT,
						 (pos - 1) >> PAGE_CACHE_SHIFT);
	}

	mutex_unlock(&fuse_inode->i_mutex);

	return ret;
}

ssize_t fuse_passthrough_splice_read(struct file *in, loff_t *ppos,
				     struct pipe_inode_info *pipe, size_t len,
				     unsigned int flags)
{
	struct fuse_file *ff = in->private_data;
	struct file *lower = ff->passthrough.filp;
	const struct cred *old_cred;
	ssize_t ret;

	if (!(lower->f_mode & FMODE_READ))
		return -EBADF;

	old_cred = override_creds(ff->passthrough.cred);
	ret = rw_verify_area(READ, lower, ppos, len);
	if (ret >= 0) {
		len = ret;
		if (lower->f_op->splice_read)
			ret = lower->f_op->splice_read(lower, ppos, pipe, len, flags);
		else
			ret = default_file_splice_read(lower, ppos, pipe, len, flags);
		if (ret > 0)
			fsnotify_access(lower);
	}
	revert_creds(old_cred);

	fuse_file_accessed(in, lower);

	return ret;
}

int fuse_passthrough_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct fuse_file *ff = file->private_data;
	struct file *lower = ff->passthrough.filp;
	const struct cred *old_cred;
	int ret;

	if (!lower->f_op->mmap)
		return -ENODEV;

	if (WARN_ON(file != vma->vm_file))
		return -EIO;

	/* the lower file must allow what the mapping allows (do_mmap_pgoff checked the FUSE file) */
	if ((vma->vm_flags & VM_SHARED) && (vma->vm_flags & VM_MAYWRITE) &&
	    !(lower->f_mode & FMODE_WRITE))
		return -EACCES;

	vma->vm_file = get_file(lower);

	old_cred = override_creds(ff->passthrough.cred);
	ret = lower->f_op->mmap(lower, vma);
	revert_creds(old_cred);

	/* mmap_region() took a reference on file for vm_file; it now holds lower instead */
	if (ret) {
		vma->vm_file = file;
		fput(lower);
	} else {
		fput(file);
	}

	fuse_file_accessed(file, lower);

	return ret;
}

int fuse_passthrough_open(struct fuse_conn *fc, int lower_fd)
{
	struct fuse_passthrough *passthrough;
	struct file *lower;
	struct inode *lower_inode;
	int res;

	if (!fc->passthrough)
		return -EPERM;

	lower = fget(lower_fd);
	if (!lower) {
		pr_err("FUSE: invalid file descriptor for passthrough.\n");
		return -EBADF;
	}

	lower_inode = file_inode(lower);
	res = -EBADF;
	if (!S_ISREG(lower_inode->i_mode) || !lower->f_op ||
	    !(lower->f_op->aio_read || lower->f_op->read) ||
	    !(lower->f_op->aio_write || lower->f_op->write)) {
		pr_err("FUSE: passthrough file misses file operations.\n");
		goto out_fput;
	}

	res = -EINVAL;
	if (lower_inode->i_sb->s_stack_depth >= FILESYSTEM_MAX_STACK_DEPTH) {
		pr_err("FUSE: fs stacking depth exceeded for passthrough\n");
		goto out_fput;
	}

	res = -ENOMEM;
	passthrough = kmalloc(sizeof(*passthrough), GFP_KERNEL);
	if (!passthrough)
		goto out_fput;

	passthrough->filp = lower;
	passthrough->cred = prepare_creds();
	if (!passthrough->cred)
		goto out_free;

	idr_preload(GFP_KERNEL);
	spin_lock(&fc->passthrough_req_lock);
	res = idr_alloc(&fc->passthrough_req, passthrough, 1, 0, GFP_ATOMIC);
	spin_unlock(&fc->passthrough_req_lock);
	idr_preload_end();

	if (res > 0)
		return res;

	put_cred(passthrough->cred);
out_free:
	kfree(passthrough);
out_fput:
	fput(lower);

	return res;
}

int fuse_passthrough_setup(struct fuse_conn *fc, struct fuse_file *ff,
			   struct fuse_open_out *openarg)
{
	struct fuse_passthrough *passthrough;
	int passthrough_fh = openarg->passthrough_fh;

	/* Default case: passthrough not negotiated or not requested for this open */
	if (!fc->passthrough || passthrough_fh <= 0)
		return -EINVAL;

	spin_lock(&fc->passthrough_req_lock);
	passthrough = idr_find(&fc->passthrough_req, passthrough_fh);
	if (passthrough)
		idr_remove(&fc->passthrough_req, passthrough_fh);
	spin_unlock(&fc->passthrough_req_lock);

	if (!passthrough)
		return -EINVAL;

	ff->passthrough = *passthrough;
	kfree(passthrough);

	return 0;
}

void fuse_passthrough_release(struct fuse_passthrough *passthrough)
{
	if (passthrough->filp) {
		fput(passthrough->filp);
		passthrough->filp = NULL;
	}
	if (passthrough->cred) {
		put_cred(passthrough->cred);
		passthrough->cred = NULL;
	}
}

static int free_fuse_passthrough(int id, void *p, void *data)
{
	fuse_passthrough_release(p);
	kfree(p);

	return 0;
}

/* registered lower files the daemon never used in an open reply */
void fuse_passthrough_free_reqs(struct fuse_conn *fc)
{
	idr_for_each(&fc->passthrough_req, free_fuse_passthrough, NULL);
	idr_destroy(&fc->passthrough_req);
}
