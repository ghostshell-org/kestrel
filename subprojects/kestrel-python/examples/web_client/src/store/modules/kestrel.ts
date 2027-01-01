import { Module } from 'vuex';

interface KestrelState {
  processes: Process[],
}

type Process = [number, string];

const kestrelModule: Module<KestrelState, any> = {
  state: {
    processes: []
  },

  mutations: {
  }
};

export default kestrelModule;
