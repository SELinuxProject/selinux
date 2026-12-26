/*
 * Stand-in for the Python C API: lets audit2why.c build with no interpreter.
 * A list doubles as its only element; the test supplies PyObject and the rest.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef struct PyObject PyObject;
typedef ssize_t Py_ssize_t;

typedef struct {
	const char *name;
	PyObject *(*meth)(PyObject *self, PyObject *args);
	int flags;
	const char *doc;
} PyMethodDef;

struct PyModuleDef {
	int base;
	const char *name;
	const char *doc;
	Py_ssize_t size;
	PyMethodDef *methods;
	void *slots, *traverse, *clear, *free;
};

#define METH_VARARGS 1
#define PyMODINIT_FUNC PyObject *
#define PyModuleDef_HEAD_INIT 0
#define PyModule_Create(def) ((void)(def), Py_None)
#define PyModule_AddIntConstant(module, name, value) ((void)(value))
#define Py_None ((PyObject *)NULL)
#define Py_RETURN_NONE return Py_None
#define Py_DECREF(op) ((void)(op))
#define PyErr_Occurred() 0
#define PyErr_SetString(type, message) ((void)(message), abort())
#define PyList_New(len) ((void)(len), Py_None)
#define PyList_Size(list) 1
#define PyList_GetItem(list, index) (list)
#define PyList_SetItem(list, index, item) ((void)(index))

extern int PyList_Type;

int PyArg_ParseTuple(PyObject *args, const char *format, ...);
PyObject *Py_BuildValue(const char *format, ...);
const char *PyUnicode_AsUTF8(PyObject *unicode);
