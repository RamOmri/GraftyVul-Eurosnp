// Pre-submit AJAX checks used by the console forms.
// Mirrors the classic pattern: form values are read, checked for emptiness,
// then pasted straight into the request body.

function checkusername() {
  var username = document.querySelector('#newuser input[name=user]').value;
  var password = document.querySelector('#newuser input[name=password]').value;
  if (username == "" || password == "") {
    toast('You must enter a username and a password', 'error');
    if (username == "") {
      document.querySelector('#newuser input[name=user]').focus();
    } else if (password == "") {
      document.querySelector('#newuser input[name=password]').focus();
    }
  } else {
    postHelper('function=1&username=' + username, function (response) {
      if (response == 1) {
        toast('Username already exists', 'error');
        document.querySelector('#newuser input[name=user]').focus();
      } else {
        document.getElementById('newuser').submit();
      }
    });
  }
}

function checkeditusername() {
  var username = document.querySelector('#edituser input[name=user]').value;
  var rusername = document.querySelector('#edituser input[name=ruser]').value;
  var password = document.querySelector('#edituser input[name=password]').value;
  if (username == "" || password == "") {
    toast('You must enter a username and a password', 'error');
    if (password == "") {
      document.querySelector('#edituser input[name=password]').focus();
    }
    if (username == "") {
      document.querySelector('#edituser input[name=user]').focus();
    }
  } else {
    if (username != rusername) {
      postHelper('function=1&username=' + username, function (response) {
        if (response == 1) {
          toast('Username already exists', 'error');
          document.querySelector('#edituser input[name=user]').focus();
        } else {
          document.getElementById('edituser').submit();
        }
      });
    } else {
      document.getElementById('edituser').submit();
    }
  }
}

function checkgroupname() {
  var groupname = document.querySelector('#newgroup input[name=name]').value;
  if (groupname == "") {
    toast('You must enter a group name', 'error');
    document.querySelector('#newgroup input[name=name]').focus();
  } else {
    postHelper('function=2&groupname=' + groupname, function (response) {
      if (response == 1) {
        toast('Group already exists', 'error');
        document.querySelector('#newgroup input[name=name]').focus();
      } else {
        document.getElementById('newgroup').submit();
      }
    });
  }
}

function checkprofilename() {
  var profilename = document.querySelector('#newprofile input[name=name]').value;
  var cspvalue = document.querySelector('#newprofile input[name=cspvalue]').value;
  if (profilename == "") {
    toast('You must enter a profile name', 'error');
    document.querySelector('#newprofile input[name=name]').focus();
  } else {
    postHelper('function=3&profilename=' + profilename, function (response) {
      if (response == 1) {
        toast('Profile already exists', 'error');
        document.querySelector('#newprofile input[name=name]').focus();
      } else {
        postHelper('function=5&cspvalue=' + cspvalue, function (response) {
          if (response == 1) {
            toast('CSP value already exists', 'error');
            document.querySelector('#newprofile input[name=cspvalue]').focus();
          } else {
            document.getElementById('newprofile').submit();
          }
        });
      }
    });
  }
}

function checkadminname() {
  var adminname = document.querySelector('#newadmin input[name=user]').value;
  var adminpass = document.querySelector('#newadmin input[name=pass]').value;
  if (adminname == "" || adminpass == "") {
    toast('You must enter a username and a password', 'error');
    if (adminname == "") {
      document.querySelector('#newadmin input[name=user]').focus();
    } else {
      document.querySelector('#newadmin input[name=pass]').focus();
    }
  } else {
    postHelper('function=4&adminname=' + adminname, function (response) {
      if (response == 1) {
        toast('Admin already exists', 'error');
        document.querySelector('#newadmin input[name=user]').focus();
      } else {
        document.getElementById('newadmin').submit();
      }
    });
  }
}

function checkquickedit() {
  var username = document.querySelector('#newsearch input[name=quickedit]').value;
  if (username == "") {
    toast('You must enter a username', 'error');
    document.querySelector('#newsearch input[name=quickedit]').focus();
  } else {
    postHelper('function=10&username=' + username, function (response) {
      if (response != "") {
        window.location.href = '/users/edit/' + response;
      } else {
        toast('Username does not exist', 'error');
        document.querySelector('#newsearch input[name=quickedit]').focus();
      }
    });
  }
  return false;
}

function enableuser(uid) {
  if (uid != "") {
    postHelper('function=6&uid=' + uid, function (response) {
      if (response == 0) {
        var cell = document.getElementById('usrenabled-' + uid);
        cell.innerHTML = '<span class="status-on">Enabled</span>';
        var btn = document.getElementById('usrtoggle-' + uid);
        btn.textContent = 'Disable';
        btn.setAttribute('onclick', 'disableuser(\'' + uid + '\')');
      }
      if (response == 1) {
        toast('This user does not belong to you', 'error');
      }
    });
  }
}

function disableuser(uid) {
  if (uid != "") {
    postHelper('function=7&uid=' + uid, function (response) {
      if (response == 0) {
        var cell = document.getElementById('usrenabled-' + uid);
        cell.innerHTML = '<span class="status-off">Disabled</span>';
        var btn = document.getElementById('usrtoggle-' + uid);
        btn.textContent = 'Enable';
        btn.setAttribute('onclick', 'enableuser(\'' + uid + '\')');
      }
      if (response == 1) {
        toast('This user does not belong to you', 'error');
      }
    });
  }
}

function enableadmin(aid) {
  if (aid != "") {
    postHelper('function=8&aid=' + aid, function (response) {
      if (response == 0) {
        var cell = document.getElementById('admenabled-' + aid);
        cell.innerHTML = '<span class="status-on">Enabled</span>';
        var btn = document.getElementById('admtoggle-' + aid);
        btn.textContent = 'Disable';
        btn.setAttribute('onclick', 'disableadmin(\'' + aid + '\')');
      }
    });
  }
}

function disableadmin(aid) {
  if (aid != "") {
    postHelper('function=9&aid=' + aid, function (response) {
      if (response == 0) {
        var cell = document.getElementById('admenabled-' + aid);
        cell.innerHTML = '<span class="status-off">Disabled</span>';
        var btn = document.getElementById('admtoggle-' + aid);
        btn.textContent = 'Enable';
        btn.setAttribute('onclick', 'enableadmin(\'' + aid + '\')');
      }
    });
  }
}

function enablegroup(gid) {
  if (gid != "") {
    postHelper('function=15&gid=' + gid, function (response) {
      if (response == 0) {
        var cell = document.getElementById('grpenabled-' + gid);
        cell.innerHTML = '<span class="status-on">Enabled</span>';
        var btn = document.getElementById('grptoggle-' + gid);
        btn.textContent = 'Disable';
        btn.setAttribute('onclick', 'disablegroup(\'' + gid + '\')');
      }
    });
  }
}

function disablegroup(gid) {
  if (gid != "") {
    postHelper('function=16&gid=' + gid, function (response) {
      if (response == 0) {
        var cell = document.getElementById('grpenabled-' + gid);
        cell.innerHTML = '<span class="status-off">Disabled</span>';
        var btn = document.getElementById('grptoggle-' + gid);
        btn.textContent = 'Enable';
        btn.setAttribute('onclick', 'enablegroup(\'' + gid + '\')');
      }
    });
  }
}
